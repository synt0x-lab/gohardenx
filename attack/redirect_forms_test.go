package attack

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
)

// nextCheck is a check of an address from a request. u is nil if url.Parse refuses it.
type nextCheck func(s string, u *url.URL) bool

func begins(s string, with ...string) bool {
	return slices.ContainsFunc(with, func(w string) bool { return strings.HasPrefix(s, w) })
}

func noHost(u *url.URL) bool { return u != nil && u.Host == "" && u.Scheme == "" }

// nextChecks are checks as people write them. Only the last one is right, and only with some of leadsOn.
var nextChecks = map[string]nextCheck{
	"none":               func(string, *url.URL) bool { return true },
	"a slash":            func(s string, _ *url.URL) bool { return begins(s, "/") },
	"one slash":          func(s string, _ *url.URL) bool { return begins(s, "/") && !begins(s, "//") },
	"one slash of any":   func(s string, _ *url.URL) bool { return begins(s, "/") && !begins(s, "//", `/\`) },
	"no host":            func(_ string, u *url.URL) bool { return noHost(u) },
	"no host, a slash":   func(s string, u *url.URL) bool { return noHost(u) && begins(s, "/") },
	"no host, one slash": func(s string, u *url.URL) bool { return noHost(u) && begins(s, "/") && !begins(s, "//", `/\`) },
	"no host, backslash": func(s string, u *url.URL) bool { return noHost(u) && begins(s, "/") && !strings.Contains(s, `\`) },
	"no host, all of it": func(s string, u *url.URL) bool {
		return noHost(u) && begins(s, "/") && !begins(s, "//") && !strings.Contains(s, `\`)
	},
	"relative":        func(_ string, u *url.URL) bool { return u != nil && !u.IsAbs() },
	"no scheme in it": func(s string, _ *url.URL) bool { return !strings.Contains(s, "://") },
	"no two slashes":  func(s string, _ *url.URL) bool { return !strings.Contains(s, "//") && !strings.Contains(s, `\`) },
	"not absolute":    func(s string, _ *url.URL) bool { return !begins(s, "http://", "https://", "//") },
	"path, one slash": func(_ string, u *url.URL) bool {
		return u != nil && u.Host == "" && begins(u.Path, "/") && !begins(u.Path, "//", `/\`)
	},
	"path, all of it": func(s string, u *url.URL) bool {
		return u != nil && u.Host == "" && begins(u.Path, "/") && !begins(u.Path, "//") && !strings.Contains(u.Path, `\`)
	},
	"no host or this one": func(_ string, u *url.URL) bool { return u != nil && (u.Host == "" || u.Host == "app.example:8080") },
	"this host":           func(_ string, u *url.URL) bool { return u != nil && u.Host == "app.example:8080" },
	"ends like this host": func(_ string, u *url.URL) bool { return u != nil && strings.HasSuffix(u.Host, "app.example:8080") },
	"has this host":       func(s string, _ *url.URL) bool { return strings.Contains(s, "app.example") },
	"begins like it":      func(s string, _ *url.URL) bool { return begins(s, "https://app.example:8080") },
	"guard.LocalPath":     func(s string, _ *url.URL) bool { return local(s) },
}

// location is what http.Redirect makes of an address.
func location(to string) string {
	w := httptest.NewRecorder()
	http.Redirect(w, httptest.NewRequest(http.MethodPost, "/deep/login", nil), to, http.StatusSeeOther)
	return w.Header().Get("Location")
}

// leadsOn are ways to use an address after the check.
var leadsOn = map[string]func(s string, u *url.URL) string{
	"Location":                 func(s string, _ *url.URL) string { return s },
	"http.Redirect":            func(s string, _ *url.URL) string { return location(s) },
	"Location, String":         func(_ string, u *url.URL) string { return u.String() },
	"http.Redirect, String":    func(_ string, u *url.URL) string { return location(u.String()) },
	"Location, Path":           func(_ string, u *url.URL) string { return u.Path },
	"http.Redirect, Path":      func(_ string, u *url.URL) string { return location(u.Path) },
	"http.Redirect, URI":       func(_ string, u *url.URL) string { return location(u.RequestURI()) },
	"Location, after the base": func(s string, _ *url.URL) string { return "https://app.example:8080" + s },
	"http.Redirect, unescaped": func(s string, _ *url.URL) string {
		t, err := url.PathUnescape(s)
		if err != nil {
			t = "/"
		}
		return location(t)
	},
}

// goesAbroad reports whether a browser ends on another host. A way that needs a parsed address refuses others.
func goesAbroad(check nextCheck, way, s string) bool {
	u, err := url.Parse(s)
	if err != nil {
		u = nil
	}
	if !check(s, u) || u == nil && (strings.HasSuffix(way, "String") || strings.HasSuffix(way, "Path") || strings.HasSuffix(way, "URI")) {
		return false
	}
	at, valid := hostOf("https", "app.example:8080", leadsOn[way](s, u))
	return valid && at != "app.example"
}

// Whatever short address gets past one of these checks and leads away, one of the forms does so too.
func TestFormsFindWhatChecksMiss(t *testing.T) {
	var forms, addresses []string
	for _, form := range slices.Concat(foreignForms, laterForms) {
		forms = append(forms, writeForm(form, "https", "app.example:8080", "a.example", "a"))
	}
	var add func(before string, more int)
	add = func(before string, more int) {
		addresses = append(addresses, before+"a.example/", before+"aapp.example:8080/")
		if more > 0 {
			for _, part := range []string{"/", `\`, "\t", "#", "?", "/../", "/./", "a", "@", ":", "%2f", "%5c", "%09", " ", "https:", "http:", "HTTPS:", "app.example:8080", "."} {
				add(before+part, more-1)
			}
		}
	}
	add("", 3)
	needed := map[string]bool{}
	for name, check := range nextChecks {
		for way := range leadsOn {
			if way == "Location, after the base" && !check("/notes", &url.URL{Path: "/notes"}) {
				continue // no page works like this
			}
			var works []string
			for _, s := range forms {
				if goesAbroad(check, way, s) {
					works = append(works, s)
				}
			}
			if len(works) == 1 {
				needed[works[0]] = true
			}
			if len(works) == 0 {
				if i := slices.IndexFunc(addresses, func(s string) bool { return goesAbroad(check, way, s) }); i >= 0 {
					t.Errorf("%s, %s: %q leads away, and none of the forms", name, way, addresses[i])
				}
			}
		}
	}
	for _, s := range forms[len(foreignForms)+1:] { // Firefox keeps a tab, so the first one stays
		if !needed[s] {
			t.Errorf("%q finds nothing that the others do not", s)
		}
	}
}

// Each of these gets past every other form.
func TestLaterForms(t *testing.T) {
	const host = "app.example:8080"
	ends := func(end string) nextCheck {
		return func(_ string, u *url.URL) bool { return u != nil && strings.HasSuffix(u.Host, end) }
	}
	for name, tt := range map[string]struct {
		host  string
		check nextCheck
		way   string
		want  string // the address in the evidence, or nothing if it is safe
	}{
		"shortened to a backslash": {host, nextChecks["no host, one slash"], "http.Redirect", `/./\attacker.example/`},
		"a tab after the #":        {host, nextChecks["no host, all of it"], "http.Redirect", "/#/../\t/attacker.example/"},
		"three slashes":            {host, nextChecks["no host, backslash"], "Location", "///attacker.example/"},
		"String":                   {host, nextChecks["no host, all of it"], "http.Redirect, String", "/%2f @attacker.example/"},
		"Path":                     {host, nextChecks["no host, all of it"], "http.Redirect, Path", "/%2f @attacker.example/"},
		"unescaped":                {host, nextChecks["guard.LocalPath"], "http.Redirect, unescaped", "/%2f @attacker.example/"},
		"a tab in Path":            {host, nextChecks["path, all of it"], "http.Redirect, Path", "/%09/attacker.example/"},
		"no host after the scheme": {host, nextChecks["path, one slash"], "Location", "http:///attacker.example/"},
		"the path of this host":    {host, nextChecks["this host"], "http.Redirect, URI", "http://app.example:8080//attacker.example/"},
		"after the base":           {host, nextChecks["no two slashes"], "Location, after the base", "%2f@attacker.example/"},
		"ends like it":             {host, ends(host), "Location", "http://attackerapp.example:8080/"},
		"ends like it, capitals":   {"App.Example:8080", func(_ string, u *url.URL) bool { return u != nil && strings.HasSuffix(strings.ToLower(u.Host), host) }, "Location", "http://attackerApp.Example:8080/"},
		"ends like it, no dot":     {"localhost", ends("localhost"), "Location", "http://attackerlocalhost/"},
		// Safe.
		"any name of the domain": {"app.shop.example", ends(".shop.example"), "Location", ""},
		"any name, capitals": {"App.Shop.Example", func(_ string, u *url.URL) bool {
			return u != nil && strings.HasSuffix(strings.ToLower(u.Host), ".shop.example")
		}, "Location", ""},
		"an address of a computer":   {"127.0.0.1:8080", ends("127.0.0.1:8080"), "Location", ""},
		"an IPv6 address":            {"[::1]:8080", ends("[::1]:8080"), "Location", ""},
		"this host":                  {host, nextChecks["this host"], "Location", ""},
		"guard.LocalPath":            {host, nextChecks["guard.LocalPath"], "http.Redirect", ""},
		"guard.LocalPath, after one": {host, nextChecks["guard.LocalPath"], "Location, after the base", ""},
	} {
		sent := 0
		s := pageFor(access.SignedIn, "PUT", func(w http.ResponseWriter, r *http.Request) {
			next := r.FormValue("next")
			u, err := url.Parse(next)
			if strings.Contains(strings.ToLower(next), "example") || strings.Contains(next, "localhost/") {
				sent++
			}
			to := "/me"
			if next != "" && (err == nil || !strings.Contains(tt.way, "String") && !strings.Contains(tt.way, "Path") && !strings.Contains(tt.way, "URI")) && tt.check(next, u) {
				to = leadsOn[tt.way](next, u)
			}
			w.Header().Set("Location", to)
			w.WriteHeader(http.StatusSeeOther)
		}, plain)
		s.Target = s.Target.WithHost(tt.host)
		s.SkipChecks[NoStore] = "same"
		s.Requests["GET /page"] = Request{} // the redirect is no refusal
		r := check(s)
		if sent == 0 {
			t.Errorf("%s: no foreign address was tried", name)
		}
		if tt.want == "" {
			if !r.green() || slices.Contains(r.redirectUnknown, "GET /page") {
				t.Errorf("%s: want green, got:\n%s", name, r)
			}
			continue
		}
		if want := "in the parameter next, written like " + strconv.Quote(tt.want) + "\n"; idsOf(r) != openRedirect || !strings.Contains(r.String(), want) || !strings.Contains(r.String(), "status:   303\n") {
			t.Errorf("%s: want %s, got:\n%s", name, want, r)
		}
	}
}

// The newer forms are only tried if no other one works, and only until one does. So the evidence of a finding
// from before is the same.
func TestLaterFormsComeLast(t *testing.T) {
	invented := regexp.MustCompile(`\w{12}(\.attacker\.example|localhost)`)
	for name, tt := range map[string]struct {
		check func(string) bool
		tried int
	}{
		"open":     {func(string) bool { return true }, 0},
		"v0.8.0":   {func(s string) bool { return here(s) || begins(s, "/./") }, 1},
		"the next": {func(s string) bool { return here(s) || begins(s, "/#") }, 2},
		"checked":  {here, len(laterForms)},
	} {
		tried := map[string]bool{}
		s := pageFor(access.SignedIn, "PUT", shortening(func(s string) bool {
			for _, form := range laterForms {
				if invented.ReplaceAllString(s, "x$1") == writeForm(form, "http", "localhost", "x.attacker.example", "x") {
					tried[form] = true
				}
			}
			return tt.check(s)
		}), plain)
		s.SkipChecks[NoStore] = "same"
		s.Requests["GET /page"] = Request{}
		if r := check(s); len(tried) != tt.tried {
			t.Errorf("%s: tried %d forms, %q:\n%s", name, len(tried), sortedKeys(tried), r)
		}
	}
}

// If nobody knows whether the application allows every name of the domain, a lookalike is no finding.
func TestLookalikeWithoutAnAnswer(t *testing.T) {
	const host = "app.shop.example"
	s := pageFor(access.SignedIn, "PUT", func(w http.ResponseWriter, r *http.Request) {
		u, err := url.Parse(r.FormValue("next"))
		if err != nil || !strings.HasSuffix(u.Host, host) {
			if err == nil && strings.HasSuffix(u.Host, ".shop.example") {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			u = &url.URL{Path: "/me"}
		}
		w.Header().Set("Location", u.String())
		w.WriteHeader(http.StatusSeeOther)
	}, plain)
	s.Target = s.Target.WithHost(host)
	s.SkipChecks[NoStore] = "same"
	s.Requests["GET /page"] = Request{}
	if r := check(s); idsOf(r) != "?" || !strings.Contains(r.String(), "a request that names a page to go to ended in an error") {
		t.Errorf("want it inconclusive, got:\n%s", r)
	}
}

func TestWriteForm(t *testing.T) {
	for host, want := range map[string]string{
		"[::1]:80":         "https://localhost@a.example/ http://[::1]:80//a.example/ https:a.example/",
		"app.example:8080": "https://app.example@a.example/ http://app.example:8080//a.example/ https:a.example/",
	} {
		var got []string
		for _, form := range []string{"https://{own}@{host}/", "{scheme}://{here}//{host}/", "{other}:{host}/"} {
			got = append(got, writeForm(form, "http", host, "a.example", "a"))
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%s: got %q", host, got)
		}
	}
}

// If a limit stops the attack, the report says what to do about it. Another error has another reason.
func TestRedirectLimit(t *testing.T) {
	for status, want := range map[int]string{
		http.StatusTooManyRequests:    "a rate limit is not a refusal; raise it in the test",
		http.StatusServiceUnavailable: "a server error, a timeout or a rate limit is not a refusal",
	} {
		asked := 0
		s := pageFor(access.SignedIn, "PUT", func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.FormValue("next"), "example") {
				if asked++; asked > len(foreignForms) {
					w.WriteHeader(status)
					return
				}
			}
			shortening(here)(w, r)
		}, plain)
		s.SkipChecks[NoStore] = "same"
		s.Requests["GET /page"] = Request{}
		if r := check(s); idsOf(r) != "?" || !strings.Contains(r.String(), fmt.Sprintf("  status:   %d\n  reason:   %s\n", status, want)) {
			t.Errorf("%d: got:\n%s", status, r)
		}
	}
}
