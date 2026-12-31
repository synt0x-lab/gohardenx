package attack

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/guard"
)

// CORS, redirects and public pages for somebody who is signed in.

const (
	putNote = "PUT /docs/{n}"
	readIt  = "GET /docs/{n}"
)

// around is the editor with cookies and something in front of it.
func around(method string, wrap func(h http.Handler) http.Handler) Spec {
	a, s := editor(method)
	return withLogin(s, wrap(a), "cookie")
}

// crossOrigin allows the origins that allow returns, and refuses writes of others if guard is set.
func crossOrigin(allow func(origin string) (named string, login bool), methods string, guard bool) func(http.Handler) http.Handler {
	return func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			o := r.Header.Get("Origin")
			if named, login := allow(o); o != "" && named != "" {
				w.Header().Set("Access-Control-Allow-Origin", named)
				if login {
					w.Header().Set("Access-Control-Allow-Credentials", "true")
				}
			}
			if r.Method == http.MethodOptions {
				w.Header().Set("Access-Control-Allow-Methods", methods)
				w.Header().Set("Access-Control-Allow-Headers", "Content-Type, X-Key")
				w.WriteHeader(http.StatusNoContent)
				return
			}
			if guard && r.Method != http.MethodGet && o != "http://localhost" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			h.ServeHTTP(w, r)
		})
	}
}

// onlyAsked allows every origin in the answer to OPTIONS and in no other.
func onlyAsked(h http.Handler) http.Handler {
	allowed := crossOrigin(anyOrigin, "PUT", false)(h)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			allowed.ServeHTTP(w, r)
			return
		}
		h.ServeHTTP(w, r)
	})
}

func anyOrigin(o string) (string, bool) { return o, true }
func only(ok func(o string) bool) func(string) (string, bool) {
	return func(o string) (string, bool) { return map[bool]string{true: o}[ok(o)], true }
}

// idsOf returns the IDs in a report, each once, and "?" for what is inconclusive.
func idsOf(r *report) string {
	var out []string
	for _, f := range r.findings {
		id := f.id
		if f.verdict == inconclusive {
			id = "?"
		}
		note(&out, id)
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

func TestCORS(t *testing.T) {
	for name, tt := range map[string]struct {
		allow   func(string) (string, bool)
		methods string
		guard   bool
		want    string
	}{
		"any origin reads":        {anyOrigin, "GET", true, foreignRead},
		"null":                    {only(func(o string) bool { return o == "null" }), "GET", true, foreignRead},
		"begins like it":          {only(func(o string) bool { return strings.HasPrefix(o, "http://localhost") }), "GET", true, foreignRead},
		"ends like it":            {only(func(o string) bool { return strings.HasSuffix(o, "localhost") }), "GET", true, foreignRead},
		"any origin writes":       {anyOrigin, "GET, PUT", false, foreignRead + " " + foreignWrite},
		"asked for, then refused": {anyOrigin, "GET, PUT", true, foreignRead},
		"another method":          {anyOrigin, "GET, put, *", false, foreignRead},
		// Safe, although it may look otherwise.
		"nothing":            {func(string) (string, bool) { return "", false }, "GET, PUT", false, ""},
		"a partner":          {only(func(o string) bool { return o == "https://partner.example" }), "GET, PUT", false, ""},
		"* without login":    {func(string) (string, bool) { return "*", false }, "GET, PUT", false, ""},
		"* with login":       {func(string) (string, bool) { return "*", true }, "GET, PUT", false, ""}, // no browser accepts this
		"any, without login": {func(o string) (string, bool) { return o, false }, "GET, PUT", false, ""},
	} {
		r := check(around("PUT", crossOrigin(tt.allow, tt.methods, tt.guard)))
		if got := idsOf(r); got != tt.want {
			t.Errorf("%s: want %q, got %q:\n%s", name, tt.want, got, r)
		}
		asked := name == "any origin writes" || name == "asked for, then refused"
		if slices.Contains(r.preflight, putNote) == asked {
			t.Errorf("%s: listed %v", name, r.preflight)
		}
	}
}

// A header that is there twice is invalid for a browser.
func TestCORSHeaderTwice(t *testing.T) {
	for _, name := range []string{"Access-Control-Allow-Origin", "Access-Control-Allow-Credentials"} {
		wantGreen(t, around("PUT", func(h http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				rec := httptest.NewRecorder()
				crossOrigin(anyOrigin, "GET, PUT", false)(h).ServeHTTP(rec, r)
				maps.Copy(w.Header(), rec.Header())
				if v := rec.Header().Get(name); v != "" {
					w.Header().Add(name, v)
				}
				w.WriteHeader(rec.Code)
				_, _ = rec.Body.WriteTo(w)
			})
		}))
	}
}

// What a browser asks before a request, and what it sends then.
func TestPreflight(t *testing.T) {
	for name, tt := range map[string]struct {
		answer  func(h http.Header, status *int)
		allowed bool
	}{
		"allowed":            {func(http.Header, *int) {}, true},
		"status":             {func(_ http.Header, status *int) { *status = 401 }, false},
		"method":             {func(h http.Header, _ *int) { h.Set("Access-Control-Allow-Methods", "POST, DELETE") }, false},
		"header":             {func(h http.Header, _ *int) { h.Set("Access-Control-Allow-Headers", "Content-Type") }, false},
		"star for a header":  {func(h http.Header, _ *int) { h.Set("Access-Control-Allow-Headers", "*") }, false}, // with a login, * is a name
		"several header":     {func(h http.Header, _ *int) { h["Access-Control-Allow-Headers"] = []string{"content-TYPE", "x-key"} }, true},
		"no login":           {func(h http.Header, _ *int) { h.Del("Access-Control-Allow-Credentials") }, false},
		"login is not true":  {func(h http.Header, _ *int) { h.Set("Access-Control-Allow-Credentials", "TRUE") }, false},
		"another origin":     {func(h http.Header, _ *int) { h.Set("Access-Control-Allow-Origin", "https://partner.example") }, false},
		"method in any case": {func(h http.Header, _ *int) { h.Set("Access-Control-Allow-Methods", "put") }, false},
	} {
		a, s := editor("PUT")
		s.Requests[putNote] = Request{Body: JSON(Marker), Header: map[string]string{"X-Key": "1", "Accept-Language": "en"}}
		var asked, sent []string
		r := check(withLogin(s, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodOptions:
				if r.Header.Get("Cookie")+r.Header.Get("X-User")+r.Header.Get("X-Key") != "" || r.ContentLength != 0 {
					t.Errorf("%s: the question has a login or a body", name)
				}
				note(&asked, r.Header.Get("Access-Control-Request-Method")+" "+r.Header.Get("Access-Control-Request-Headers"))
				w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
				w.Header().Set("Access-Control-Allow-Credentials", "true")
				w.Header().Set("Access-Control-Allow-Methods", "GET, PUT")
				w.Header().Set("Access-Control-Allow-Headers", "content-type,x-key")
				status := 204
				tt.answer(w.Header(), &status)
				w.WriteHeader(status)
				return
			case r.Method == "PUT" && r.Header.Get("Sec-Fetch-Site") == "cross-site":
				note(&sent, r.Header.Get("Content-Type")+" "+r.Header.Get("X-Key")+" "+r.Header.Get("Sec-Fetch-Mode"))
			}
			a.ServeHTTP(w, r)
		}), "cookie"))
		if want := map[bool]string{true: foreignWrite}[tt.allowed]; idsOf(r) != want {
			t.Errorf("%s: want %q, got:\n%s", name, want, r)
		}
		if !slices.Equal(asked, []string{"PUT content-type,x-key"}) || (len(sent) > 0) != tt.allowed || tt.allowed && sent[0] != "application/json 1 cors" {
			t.Errorf("%s: asked %q, sent %q", name, asked, sent)
		}
	}
}

// A form is attackCrossSite's. JSON needs the question also for a POST.
func TestCORSWithPost(t *testing.T) {
	jsonOnly := func(h http.Handler) http.Handler {
		return refuse(func(r *http.Request) bool { return r.Header.Get("Content-Type") != "application/json" }, h)
	}
	for name, body := range map[string]Body{"form": Form(url.Values{"text": {Marker}}), "JSON": JSON(Marker)} {
		a, s := editor("POST")
		s.Requests[editDoc] = Request{Body: body}
		asked := 0
		h := crossOrigin(anyOrigin, "GET", false)(jsonOnly(a))
		if name == "form" {
			h = crossOrigin(anyOrigin, "GET", true)(a)
		}
		r := check(withLogin(s, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodOptions {
				asked++
			}
			h.ServeHTTP(w, r)
		}), "cookie"))
		want := map[string]string{"form": foreignRead, "JSON": foreignRead + " " + foreignWrite}[name]
		if idsOf(r) != want || (asked > 0) != (name == "JSON") {
			t.Errorf("%s: want %q, asked %d times, got:\n%s", name, want, asked, r)
		}
	}
}

// Where a browser sends every write without asking, GHX-CORS-02 is not tried at all, and the report says so once.
func TestCORSNotTriedForForms(t *testing.T) {
	const line = "Not tried whether another origin may send a write with CORS (GHX-CORS-02)"
	form := Form(url.Values{"text": {Marker}})
	for name, tt := range map[string]struct {
		method, login string
		body          Body
		header        map[string]string
		change        func(*Spec)
		want          bool
	}{
		"form":                {"POST", "cookie", form, nil, nil, true},
		"no body":             {"POST", "cookie", Body{}, nil, nil, true},
		"JSON":                {"POST", "cookie", JSON(Marker), nil, nil, false},
		"a header":            {"POST", "cookie", form, map[string]string{"X-Asked": "yes"}, nil, false},
		"PUT":                 {"PUT", "cookie", form, nil, nil, false},
		"login not sent":      {"POST", "bearer", form, nil, nil, false}, // listed as such
		"PUT, login not sent": {"PUT", "bearer", form, nil, nil, false},
		"nobody writes": {"POST", "cookie", form, nil, func(s *Spec) {
			s.Rules[editDoc] = access.Nobody
			delete(s.Requests, editDoc)
		}, false},
	} {
		a, s := editor(tt.method)
		s.Requests[tt.method+" /docs/{n}"] = Request{Body: tt.body, Header: tt.header}
		if tt.change != nil {
			tt.change(&s)
		}
		r := check(withLogin(s, a, tt.login))
		if n := strings.Count(r.String(), line); n != map[bool]int{true: 1}[tt.want] {
			t.Errorf("%s: %d lines, want %v:\n%s", name, n, tt.want, r)
		}
	}
	// A write that nobody may use does not count. One whose rule cannot be tested does, because nobody knows.
	for name, tt := range map[string]struct {
		rule access.Rule
		want bool
	}{"nobody": {access.Nobody, true}, "no plan": {access.Owner("ghost"), false}} {
		a, s := editor("POST")
		s.Requests[editDoc] = Request{Body: form}
		const other = "PUT /ghosts/1"
		a.HandleFunc(other, http.NotFound)
		s.Routes = append(s.Routes, other)
		s.Rules[other] = tt.rule
		if r := check(withLogin(s, a, "cookie")); strings.Contains(r.String(), line) != tt.want {
			t.Errorf("%s: want %v:\n%s", name, tt.want, r)
		}
	}
	// One write that needs the question is enough, in either order.
	for _, other := range []string{"DELETE /docs/{n}/a", "PUT /docs/{n}/z"} {
		a, s := editor("POST")
		a.HandleFunc(other, a.in(func(w http.ResponseWriter, r *http.Request) {
			if _, ok := a.docs[who(r)+"/"+r.PathValue("n")]; !ok {
				http.NotFound(w, r)
			}
		}))
		s.Routes = append(s.Routes, other)
		s.Rules[other] = s.Rules[editDoc]
		s.Requests[editDoc] = Request{Body: form}
		if r := check(withLogin(s, a, "cookie")); strings.Contains(r.String(), line) {
			t.Errorf("%s:\n%s", other, r)
		}
	}
}

// What the report says about who can use it.
func TestCORSAndSameSite(t *testing.T) {
	for cookie, want := range map[string]string{
		"":                             "A browser sends a login cookie with SameSite=Lax or Strict only from a page of the same site, such as another subdomain",
		"session=x; SameSite=Lax":      "The session cookie has SameSite, so a browser sends it only from a page of the same site, such as another subdomain. An attacker needs one that is allowed too",
		"session=x":                    "The session cookie has no SameSite. Some browsers then send it only from a page of the same site, such as another subdomain. Others send it from any website, unless they block third-party cookies",
		"session=x; SameSite=wrong":    "The session cookie has no SameSite. Some",
		"session=x; SameSite=None":     "The session cookie has SameSite=None, so a browser sends it from any website, unless it blocks third-party cookies",
		"other=x; SameSite=Lax":        "A browser sends a login cookie",
		"session=x; SameSite=Strict  ": "The session cookie has SameSite",
	} {
		r := check(around("PUT", func(h http.Handler) http.Handler {
			return crossOrigin(anyOrigin, "GET, PUT", false)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if cookie != "" {
					w.Header().Add("Set-Cookie", cookie)
				}
				h.ServeHTTP(w, r)
			}))
		}))
		told := 0
		for _, f := range r.findings {
			if f.id == foreignRead || f.id == foreignWrite {
				told++
				if !strings.Contains(f.evidence, want) {
					t.Errorf("%q: %s", cookie, f.evidence)
				}
			}
		}
		if told != 3 || strings.Contains(r.String(), "another website may") {
			t.Errorf("%q: %d findings:\n%s", cookie, told, r)
		}
	}
}

// Without a login that a browser sends, or without anything personal, there is no finding,
// and the report says so.
func TestCORSNotChecked(t *testing.T) {
	a, s := editor("PUT")
	r := check(withLogin(s, crossOrigin(anyOrigin, "GET, PUT", false)(a), "bearer"))
	if !r.green() || !slices.Equal(r.corsNotAmbient, []string{"anna", "ben"}) || !slices.Equal(r.notAmbient, []string{putNote}) {
		t.Errorf("bearer: got:\n%s", r)
	}
	// On a public page, the first actor is taken.
	a, s = editor("PUT")
	a.HandleFunc("GET /page", greeting)
	s.Routes, s.Rules["GET /page"] = append(s.Routes, "GET /page"), access.Public
	if r = check(withLogin(s, crossOrigin(anyOrigin, "GET, PUT", false)(a), "bearer")); !r.green() || !slices.Equal(r.corsNotAmbient, []string{"anna", "ben"}) || len(r.corsOpen) > 0 {
		t.Errorf("bearer, public page: got:\n%s", r)
	}
	r = check(pageFor(access.SignedIn, "PUT", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "hello") }, crossOrigin(anyOrigin, "GET", true)))
	if idsOf(r) != foreignRead || !slices.Equal(r.corsOpen, []string{"GET /page"}) {
		t.Errorf("nothing personal: got:\n%s", r)
	}
	r = check(around("PUT", func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodOptions || r.Method == http.MethodGet && r.Header.Get("Origin") != "" {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			h.ServeHTTP(w, r)
		})
	}))
	if idsOf(r) != "?" || !strings.Contains(r.String(), "a request from another origin ended in an error") || !strings.Contains(r.String(), "(OPTIONS) ended in an error") {
		t.Errorf("errors: got:\n%s", r)
	}
}

// pageFor adds a page to the editor. Everything else has no-store.
func pageFor(rule access.Rule, method string, page http.HandlerFunc, wrap func(http.Handler) http.Handler) Spec {
	a, s := editor(method)
	if !slices.ContainsFunc(rule.Grants, func(g access.Grant) bool { return g.Who == access.WhoAnyone }) {
		page = a.in(page)
	}
	a.HandleFunc("GET /page", page)
	s.Routes, s.Rules["GET /page"] = append(s.Routes, "GET /page"), rule
	delete(s.SkipChecks, NoStore)
	return withLogin(s, wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/page" {
			w.Header().Set("Cache-Control", "no-store")
		}
		a.ServeHTTP(w, r)
	})), "cookie")
}

func plain(h http.Handler) http.Handler { return h }

// greeting is a page that says the name of who is signed in, with the text in Sees.
func greeting(w http.ResponseWriter, r *http.Request) {
	_, _ = io.WriteString(w, "Hello! ")
	if name := who(r); name != "" {
		_, _ = fmt.Fprintf(w, "I am %s!", name)
	}
}

func TestPublicPageForSignedIn(t *testing.T) {
	everybodySees := func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "I am anna! I am ben!") }
	for name, tt := range map[string]struct {
		page http.HandlerFunc
		wrap func(http.Handler) http.Handler
		skip bool
		want string
	}{
		"greets":                   {greeting, plain, false, storedPublic},
		"greets, skipped":          {greeting, plain, true, ""},
		"greets, and any origin":   {greeting, crossOrigin(anyOrigin, "GET", true), true, foreignRead},
		"the same for everybody":   {func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "Hello!") }, plain, false, ""},
		"shows names to everybody": {everybodySees, plain, false, ""},
		"greets, no-store": {func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "No-Store")
			greeting(w, r)
		}, plain, false, ""},
		"greets, not to be kept": {func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusForbidden); greeting(w, r) }, plain, false, "?"},
		"fails for those signed in": {func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(map[bool]int{true: 200, false: 500}[who(r) == ""])
		}, plain, false, "?"},
		"fails only without Origin": {func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(map[bool]int{true: 200, false: 500}[who(r) == "" || r.Header.Get("Origin") != ""])
		}, plain, false, "?"},
		"repeats the address, moved": {func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/me", http.StatusMovedPermanently) }, plain, false, ""},
	} {
		s := pageFor(access.Public, "PUT", tt.page, tt.wrap)
		if tt.skip {
			s.SkipChecks[NoStore] = "a test"
		}
		r := check(s)
		if idsOf(r) != tt.want || tt.want == "?" && !strings.Contains(r.String(), "a public page for somebody who is signed in ended in an error") && !strings.Contains(name, "kept") {
			t.Errorf("%s: want %q, got:\n%s", name, tt.want, r)
		}
	}
	// With SkipChecks, a public page that breaks the rule is a reason to keep the entry.
	s := pageFor(access.Public, "PUT", greeting, plain)
	s.SkipChecks[NoStore] = "a test"
	if r := check(s); slices.Contains(r.skippedGood, NoStore) {
		t.Errorf("not needed? got:\n%s", r)
	}
	// A public LoginCheck is opened by everybody anyway, and is not reported twice.
	s = pageFor(access.Public, "PUT", greeting, plain)
	s.LoginCheck = "GET /page"
	if r := check(s); idsOf(r) != storedAnswer {
		t.Errorf("LoginCheck: got:\n%s", r)
	}
}

// going redirects to the address in next, if check lets it pass.
func going(check func(string) bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		to := r.FormValue("next")
		if to == "" || !check(to) {
			to = "/me"
		}
		w.Header().Set("Location", to)
		w.WriteHeader(http.StatusSeeOther)
	}
}

// here lets only paths of the application pass, for a browser too.
func here(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Host == "" && u.Scheme == "" && strings.HasPrefix(s, "/") && !strings.HasPrefix(s, "//") && !strings.ContainsAny(s, "\\\t\r\n")
}

// shortening is going with http.Redirect, which shortens a path.
func shortening(check func(string) bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		to := r.FormValue("next")
		if to == "" || !check(to) {
			to = "/me"
		}
		http.Redirect(w, r, to, http.StatusSeeOther)
	}
}

func local(s string) bool { return guard.LocalPath(s, "") != "" }

func TestRedirect(t *testing.T) {
	yes := func(string) bool { return true }
	for name, tt := range map[string]struct {
		page http.HandlerFunc
		want string // in the evidence, after "written like "
	}{
		"anywhere":            {going(yes), `"https://attacker.example/"`},
		"a slash is enough":   {going(func(s string) bool { return strings.HasPrefix(s, "/") }), `"//attacker.example/"`},
		"backslash forgotten": {going(func(s string) bool { return strings.HasPrefix(s, "/") && !strings.HasPrefix(s, "//") }), `"/\\attacker.example/"`},
		"url.Parse, no host":  {going(func(s string) bool { u, err := url.Parse(s); return err == nil && u.Host == "" }), `"/\\attacker.example/"`},
		"two backslashes":     {going(func(s string) bool { return !strings.Contains(s, "//") && !strings.HasPrefix(s, `/\`) }), `"\\\\attacker.example/"`},
		"no slash after https": {going(func(s string) bool {
			u, err := url.Parse(s)
			return err == nil && u.Host == "" && !strings.Contains(s, `\`)
		}), `"https:attacker.example/"`},
		"control character": {going(func(s string) bool {
			return strings.HasPrefix(s, "/") && !strings.HasPrefix(s, "//") && !strings.HasPrefix(s, `/\`)
		}), `"/\t/attacker.example/"`},
		"begins like it": {going(func(s string) bool {
			return strings.HasPrefix(s, "http://localhost") || strings.HasPrefix(s, "https://localhost")
		}), `"https://localhost.attacker.example/"`},
		"login in front": {going(func(s string) bool {
			return !strings.Contains(s, "localhost.") && (strings.HasPrefix(s, "http://localhost") || strings.HasPrefix(s, "https://localhost"))
		}), `"https://localhost@attacker.example/"`},
		"http.Redirect": {func(w http.ResponseWriter, r *http.Request) {
			to := r.URL.Query().Get("next")
			if !strings.HasPrefix(to, "/") || strings.HasPrefix(to, "//") {
				to = "/me"
			}
			http.Redirect(w, r, to, http.StatusFound)
		}, `"/\\attacker.example/"`},
		"http.Redirect, two slashes forgotten in the middle": {shortening(func(s string) bool {
			u, err := url.Parse(s)
			return err == nil && u.Host == "" && strings.HasPrefix(s, "/") && !strings.HasPrefix(s, "//") && !strings.HasPrefix(s, `/\`)
		}), `"/./\\attacker.example/"`},
		// Safe.
		"checked":                        {going(here), ""},
		"checked, http.Redirect":         {shortening(here), ""},
		"guard.LocalPath":                {going(local), ""},
		"guard.LocalPath, http.Redirect": {shortening(local), ""},
		// Without http.Redirect, the path stays as it is, and a browser stays here.
		"a backslash later in the path": {going(func(s string) bool {
			return strings.HasPrefix(s, "/") && !strings.HasPrefix(s, "//") && !strings.HasPrefix(s, `/\`) && !strings.Contains(s, "\t")
		}), ""},
		"only in a parameter": {func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "/me?next="+url.QueryEscape(r.URL.Query().Get("next")))
			w.WriteHeader(http.StatusSeeOther)
		}, ""},
		"always a partner": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "https://partner.example/")
			w.WriteHeader(http.StatusSeeOther)
		}, ""},
		"not followed": {func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", r.URL.Query().Get("next"))
			w.WriteHeader(http.StatusOK)
		}, ""},
		"no redirect": {func(http.ResponseWriter, *http.Request) {}, ""},
	} {
		s := pageFor(access.SignedIn, "PUT", tt.page, plain)
		s.SkipChecks[NoStore] = "same"
		s.Requests["GET /page"] = Request{} // the redirect is no refusal
		r := check(s)
		if tt.want == "" {
			if !r.green() {
				t.Errorf("%s: want green, got:\n%s", name, r)
			}
			listed := name == "only in a parameter" || name == "always a partner"
			if slices.Contains(r.redirectUnknown, "GET /page") != listed {
				t.Errorf("%s: listed %v", name, r.redirectUnknown)
			}
			continue
		}
		if idsOf(r) != openRedirect || !strings.Contains(r.String(), "in the parameter next, written like "+tt.want) || !strings.Contains(r.String(), "GET /page as anna, with "+tt.want+" in next (cred") {
			t.Errorf("%s: want %s, got:\n%s", name, tt.want, r)
		}
	}
}

// A login that takes the address from a JSON body, and one that reads it from the query and
// refuses fields that it does not know.
func TestRedirectInJSON(t *testing.T) {
	const listed = "RedirectIn had no effect: the answer did not lead to a page of the application.\nCheck the names. They are tried in the query, in a form and at the top of a\nJSON object, not inside another field, and only the Location header counts:\n  POST /login\n"
	const refused = "So none was tried. If one does, name it in Request.RedirectIn:\n  POST /login, in the JSON body\n"
	own := func(to string) bool {
		return strings.HasPrefix(to, "/") && !strings.HasPrefix(to, "//") && !strings.ContainsAny(to, "\\\t")
	}
	anywhere := func(string) bool { return true }
	plain := JSON(map[string]string{"name": "anna"})
	for name, tt := range map[string]struct {
		field  string // that leads on, or a parameter of the query with a question mark
		allow  func(string) bool
		known  []string // others are an error; all are known if nil
		status int      // of that error
		body   Body
		in     []string
		want   string
		text   string
	}{
		"any page":                      {"next", anywhere, nil, 0, plain, nil, openRedirect, "a foreign host that was in the field next of the JSON body"},
		"only usual names are guessed":  {"wohin", anywhere, nil, 0, plain, nil, "", ""},
		"it is named":                   {"wohin", anywhere, nil, 0, plain, []string{"wohin"}, openRedirect, "in wohin of the JSON body (credentials omitted)"},
		"it is in the body, and named":  {"next", anywhere, nil, 0, JSON(map[string]string{"name": "anna", "next": "/me"}), []string{"next"}, openRedirect, "in the field next"},
		"named in another case":         {"next", anywhere, nil, 0, JSON(map[string]string{"name": "anna", "next": "/me"}), []string{"Next"}, openRedirect, "in the field Next"},
		"a number stands before it":     {"next", anywhere, nil, 0, Body{ContentType: "application/json", Data: ` { "n" : 12 , "next" : "/me" , "name":"anna" } `}, []string{"next"}, openRedirect, "in the field next"},
		"known fields only, and named":  {"next", anywhere, []string{"name", "next"}, 400, plain, []string{"next"}, openRedirect, "in the field next"},
		"an error, and it is named":     {"next", anywhere, []string{"name", "next"}, 500, plain, []string{"next"}, openRedirect, "in the field next"},
		"the query, strict about JSON":  {"?next", anywhere, []string{"name"}, 400, plain, nil, openRedirect, "in the parameter next"},
		"named, and it is a fault":      {"next", anywhere, []string{"name"}, 500, plain, []string{"next"}, "?", "a request that names a page to go to ended in an error"},
		"own pages":                     {"next", own, nil, 0, plain, nil, "", ""},
		"own pages, and it is named":    {"next", own, []string{"name", "next"}, 400, plain, []string{"next"}, "", ""},
		"it never leads on":             {"next", func(string) bool { return false }, nil, 0, plain, nil, "", ""},
		"named, and it never leads on":  {"next", func(string) bool { return false }, nil, 0, plain, []string{"next"}, "", listed},
		"known fields only":             {"next", anywhere, []string{"name", "next"}, 400, plain, nil, "", refused},
		"other fields are a fault":      {"next", anywhere, []string{"name", "next"}, 500, plain, nil, "", refused},
		"in the body, and nobody names": {"next", anywhere, nil, 0, JSON(map[string]string{"name": "anna", "next": "/me"}), nil, openRedirect, "in the field next of the JSON body"},
		"the same in another case":      {"next", anywhere, nil, 0, JSON(map[string]string{"name": "anna", "Next": "/me"}), nil, openRedirect, "in the field next of the JSON body"},
		"in the body, others fail":      {"next", anywhere, []string{"name", "next"}, 500, JSON(map[string]string{"name": "anna", "next": "/me"}), nil, openRedirect, refused},
		"a list":                        {"next", anywhere, nil, 0, JSON([]string{"anna"}), nil, "", ""},
	} {
		a, both := newTiny(), false
		a.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
			in := map[string]any{}
			body, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(body, &in) // a list has no fields
			for k, v := range in {
				if text, _ := v.(string); strings.Contains(text, "-0") && r.URL.Query().Has(k) {
					both = true
				}
				if tt.known != nil && !slices.Contains(tt.known, k) {
					w.WriteHeader(tt.status)
					return
				}
			}
			to := r.URL.Query().Get(strings.TrimPrefix(tt.field, "?"))
			if !strings.HasPrefix(tt.field, "?") {
				to = ""
				for k, v := range in {
					if strings.EqualFold(k, tt.field) {
						to, _ = v.(string)
					}
				}
			}
			if to == "" || !tt.allow(to) {
				_, _ = io.WriteString(w, "welcome")
				return
			}
			w.Header().Set("Location", to)
			w.WriteHeader(http.StatusSeeOther)
		})
		s := a.spec()
		s.Routes, s.Rules = []string{"POST /login"}, access.Rules{"POST /login": access.Public}
		s.Requests = map[string]Request{"POST /login": {Body: tt.body, RedirectIn: tt.in}}
		r := check(s)
		lists := len(r.redirectNamed) + len(r.redirectRefused) + len(r.redirectUnknown)
		if got := idsOf(r); got != tt.want || !strings.Contains(r.String(), tt.text) || both || tt.want == "" && (lists > 0) != (tt.text != "") {
			t.Errorf("%s: want %q with %q, both at once: %v, got:\n%s", name, tt.want, tt.text, both, r)
		}
	}
}

// A page that only leads on somebody who is signed in, and is asked with a body.
func TestRedirectInJSONSignedIn(t *testing.T) {
	a := newTiny()
	a.HandleFunc("GET /start", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Next string }
		if _ = json.NewDecoder(r.Body).Decode(&in); who(r) != "" && in.Next != "" {
			w.Header().Set("Location", in.Next)
			w.WriteHeader(http.StatusSeeOther)
		}
	})
	s := a.spec()
	s.Routes, s.Rules["GET /start"] = a.Routes(), access.Public
	s.Requests["GET /start"] = Request{Body: JSON(map[string]string{"name": "anna"})}
	if r := check(s); idsOf(r) != openRedirect || !strings.Contains(r.String(), "GET /start as anna, with ") {
		t.Errorf("got:\n%s", r)
	}
}

func TestTextsInJSON(t *testing.T) {
	value := func(i int) string { return []string{"/a", "/b"}[i] }
	for data, want := range map[string]string{
		`{}`:                           `{"next":"/a","to":"/b"}`,
		` {"n":1} `:                    `{"next":"/a","to":"/b","n":1}`,
		`{"To": [1, {"to":2}],"n":1}`:  `{"next":"/a","To": "/b","n":1}`,
		`{"next" : 12 ,"to":{ }}`:      `{"next" : "/a" ,"to":"/b"}`,
		`{"id":{id},"to":{id}}`:        `{"next":"/a","id":{id},"to":"/b"}`,
		`{"next":"{id}","n":{"to":1}}`: `{"to":"/b","next":"/a","n":{"to":1}}`,
	} {
		b := Body{ContentType: "application/json", Data: data}
		if got := b.withTexts([]string{"next", "to"}, value).Data; got != want || !b.isObject() {
			t.Errorf("%s: got %s, want %s", data, got, want)
		}
	}
	for _, b := range []Body{{}, JSON(1), JSON([]int{1}), JSON(nil), textForm(), {ContentType: "application/json", Data: `{"a":`}, {ContentType: "text/plain", Data: "{}"}} {
		if b.isObject() || len(b.fields()) > 0 {
			t.Errorf("%q is no object", b.Data)
		}
	}
}

func TestRedirectIn(t *testing.T) {
	by := func(name string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			to := r.FormValue(name)
			if to == "" {
				to = "/me"
			}
			w.Header().Set("Location", to)
			w.WriteHeader(http.StatusSeeOther)
		}
	}
	run := func(page http.HandlerFunc, q Request) *report {
		s := pageFor(access.SignedIn, "PUT", page, plain)
		s.SkipChecks[NoStore] = "same"
		s.Requests["GET /page"] = q
		return check(s)
	}
	if r := run(by("wohin"), Request{}); !r.green() || !slices.Equal(r.redirectUnknown, []string{"GET /page"}) || !strings.Contains(r.String(), "name it in Request.RedirectIn:\n  GET /page\n") {
		t.Errorf("unknown name: got:\n%s", r)
	}
	if r := run(by("wohin"), Request{RedirectIn: []string{"wohin"}}); idsOf(r) != openRedirect {
		t.Errorf("RedirectIn: got:\n%s", r)
	}
	if r := run(by("wohin"), Request{RedirectIn: []string{"whoin"}}); !r.green() || !slices.Equal(r.redirectNamed, []string{"GET /page"}) || len(r.redirectUnknown) > 0 {
		t.Errorf("misspelled: got:\n%s", r)
	}
	if r := run(by("wohin"), Request{RedirectIn: []string{""}}); idsOf(r) != "?" || !strings.Contains(r.String(), "RedirectIn has an empty name") {
		t.Errorf("empty: got:\n%s", r)
	}
	// A parameter of the ordinary request keeps its value, unless RedirectIn names it.
	var seen []string
	dates := func(w http.ResponseWriter, r *http.Request) {
		note(&seen, r.URL.Query().Get("to"))
		by("next")(w, r)
	}
	if r := run(dates, Request{Query: map[string]string{"to": "2026-01-31"}}); idsOf(r) != openRedirect || !slices.Equal(seen, []string{"2026-01-31"}) {
		t.Errorf("own parameter: %q, got:\n%s", seen, r)
	}
}

// A browser goes on to Location only with these statuses:
// https://fetch.spec.whatwg.org/#redirect-status
func TestRedirectStatus(t *testing.T) {
	for _, status := range []int{200, 201, 300, 301, 302, 303, 304, 305, 306, 307, 308} {
		s := pageFor(access.SignedIn, "PUT", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "/me")
			if to := r.FormValue("next"); to != "" {
				w.Header().Set("Location", to)
			}
			w.WriteHeader(status)
		}, plain)
		s.SkipChecks[NoStore] = "same"
		s.Requests["GET /page"] = Request{}
		want := map[bool]string{true: openRedirect}[slices.Contains([]int{301, 302, 303, 307, 308}, status)]
		if r := check(s); idsOf(r) != want || len(r.redirectUnknown) > 0 {
			t.Errorf("%d: want %q, got:\n%s", status, want, r)
		}
	}
}

// A login page often leads somebody on who is signed in already, and shows a form to others.
func TestRedirectOfPublicPage(t *testing.T) {
	leadsOn := func(whom func(name string) bool, unless string, check func(string) bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if to := r.FormValue("next"); whom(who(r)) && (unless == "" || r.FormValue(unless) != "" || to != "") {
				if to == "" || !check(to) {
					to = "/me"
				}
				w.Header().Set("Location", to)
				w.WriteHeader(http.StatusSeeOther)
			}
		}
	}
	signedIn, visitor := func(s string) bool { return s != "" }, func(s string) bool { return s == "" }
	anywhere := func(string) bool { return true }
	for name, tt := range map[string]struct {
		page   http.HandlerFunc
		in     []string // RedirectIn
		want   string
		actors string
		listed string
	}{
		"signed in":                    {page: leadsOn(signedIn, "", anywhere), want: openRedirect, actors: "anna"},
		"signed in, only with next":    {page: leadsOn(signedIn, "next", anywhere), want: openRedirect, actors: "anna"},
		"visitor":                      {page: leadsOn(visitor, "", anywhere), want: openRedirect, actors: Anonymous},
		"everybody":                    {page: leadsOn(func(string) bool { return true }, "", anywhere), want: openRedirect, actors: Anonymous + " anna"},
		"checked":                      {page: leadsOn(signedIn, "", here)},
		"signed in, RedirectIn":        {page: leadsOn(signedIn, "", here), in: []string{"next"}},
		"signed in, fixed":             {page: leadsOn(signedIn, "", func(string) bool { return false }), listed: "unknown"},
		"signed in, fixed, RedirectIn": {page: leadsOn(signedIn, "", func(string) bool { return false }), in: []string{"wohin"}, listed: "named"},
		"never":                        {page: leadsOn(func(string) bool { return false }, "", anywhere)},
		"never, RedirectIn":            {page: leadsOn(func(string) bool { return false }, "", anywhere), in: []string{"wohin"}, listed: "named"},
	} {
		s := pageFor(access.Public, "PUT", tt.page, plain)
		s.Requests["GET /page"] = Request{RedirectIn: tt.in}
		r := check(s)
		actors := ""
		if len(r.findings) > 0 {
			actors = strings.Join(r.findings[0].actors, " ")
		}
		if idsOf(r) != tt.want || actors != tt.actors || slices.Contains(r.redirectUnknown, "GET /page") != (tt.listed == "unknown") || slices.Contains(r.redirectNamed, "GET /page") != (tt.listed == "named") {
			t.Errorf("%s: want %q as %q, listed %q, got:\n%s", name, tt.want, tt.actors, tt.listed, r)
		}
	}
}

// A parameter that is checked well may hide another one that is not.
func TestRedirectBySeveralNames(t *testing.T) {
	yes := func(string) bool { return true }
	// inTurn uses the first of these parameters that the request has. open are not checked.
	inTurn := func(names []string, open ...string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			for _, n := range names {
				if v := r.FormValue(n); v != "" {
					going(func(s string) bool { return slices.Contains(open, n) || here(s) })(w, &http.Request{Method: "GET", URL: &url.URL{RawQuery: "next=" + url.QueryEscape(v)}})
					return
				}
			}
			going(yes)(w, &http.Request{Method: "GET", URL: &url.URL{}})
		}
	}
	six := []string{"next", "url", "to", "back", "goto", "wohin"}
	held := map[bool]int{} // with a finding or not
	for name, tt := range map[string]struct {
		page http.HandlerFunc
		in   []string
		want string // the parameter
		more bool
	}{
		"both checked":                     {inTurn([]string{"next", "url"}), nil, "", false},
		"the second is open":               {inTurn([]string{"next", "url"}, "url"), nil, "url", false},
		"the order of the names is not it": {inTurn([]string{"url", "next"}, "next"), nil, "next", false},
		"the fourth is open":               {inTurn(six[:4], "back"), nil, "back", false},
		"four are checked":                 {inTurn(six[:4]), nil, "", false},
		"the fifth is open":                {inTurn(six[:5], "goto"), nil, "", true},
		"the fifth is named":               {inTurn(six[:5], "goto"), []string{"goto"}, "goto", false},
		"a named one does not count":       {inTurn([]string{"wohin", "next", "url", "to", "back"}, "back"), []string{"wohin"}, "back", false},
		"the last is named":                {inTurn(six, "wohin"), []string{"wohin"}, "wohin", true},
	} {
		s := pageFor(access.SignedIn, "PUT", tt.page, plain)
		s.SkipChecks[NoStore] = "same"
		s.Requests["GET /page"] = Request{RedirectIn: tt.in}
		sent, do := 0, s.Target.do
		s.Target.do = func(r *http.Request) exchange {
			if r.URL.Path == "/page" {
				sent++
			}
			return do(r)
		}
		r := check(s)
		if want := map[bool]string{true: openRedirect}[tt.want != ""]; idsOf(r) != want || tt.want != "" && !strings.Contains(r.String(), "in the parameter "+tt.want+",") {
			t.Errorf("%s: want %q, got:\n%s", name, tt.want, r)
		}
		if slices.Contains(r.redirectMore, "GET /page") != tt.more || len(r.redirectUnknown)+len(r.redirectNamed) > 0 {
			t.Errorf("%s: listed %v, got:\n%s", name, r.redirectMore, r)
		}
		if tt.more && !strings.Contains(r.String(), "More than 4 usual parameters change where these lead, and the others were not\ntried. Name them in Request.RedirectIn:\n  GET /page\n") {
			t.Errorf("%s: got:\n%s", name, r)
		}
		if sent > 70 {
			t.Errorf("%s: %d requests", name, sent)
		}
		held[tt.want != ""] = r.heldOn["GET /page"]
	}
	if held[true] != held[false]-1 {
		t.Errorf("a route with a finding counts as held too: %v", held)
	}
}

// A form can carry the address too, and an ordinary redirect after a write is needed for it.
func TestRedirectAfterWrite(t *testing.T) {
	for name, open := range map[string]bool{"open": true, "checked": false} {
		a, s := editor("POST")
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "POST" {
				a.ServeHTTP(w, r)
				return
			}
			b, _ := io.ReadAll(r.Body)
			body, _ := url.ParseQuery(string(b))
			r.Body = io.NopCloser(strings.NewReader(body.Get("text")))
			rec := httptest.NewRecorder()
			a.ServeHTTP(rec, r)
			if rec.Code != 200 {
				w.WriteHeader(rec.Code)
				return
			}
			to := body.Get("next")
			if to == "" || !open && !here(to) {
				to = "/docs/1"
			}
			w.Header().Set("Location", to)
			w.WriteHeader(http.StatusSeeOther)
		})
		r := check(withLogin(s, refuse(func(r *http.Request) bool { return r.Header.Get("Origin") != "http://localhost" }, h), "cookie"))
		if want := map[bool]string{true: openRedirect}[open]; idsOf(r) != want {
			t.Errorf("%s: want %q, got:\n%s", name, want, r)
		}
	}
}

// Routes that were left out or have no rule get none of the new requests, not even OPTIONS.
func TestNewRequestsOnlyWithARule(t *testing.T) {
	for name, tt := range map[string]struct {
		route   string
		left    bool
		skipped bool
	}{
		"OPTIONS left out":     {"OPTIONS /docs/{n}", true, true},
		"OPTIONS without rule": {"OPTIONS /docs/{n}", false, true},
		"everything left out":  {"/", true, true},
		"fallback left out":    {"/ (fallback)", true, true},
		"another page":         {"OPTIONS /other", true, false},
		"another method":       {"GET /docs/{n}/print", true, false},
	} {
		a, s := editor("PUT")
		s.Routes = append(s.Routes, tt.route)
		if tt.left {
			s.LeftOut = []LeftOut{{Routes: []string{tt.route}, Reason: "a test"}}
		}
		asked := 0
		r := check(withLogin(s, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodOptions {
				asked++
			}
			a.ServeHTTP(w, r)
		}), "cookie"))
		if (asked == 0) != tt.skipped || slices.Contains(r.corsNotAsked, putNote) != tt.skipped {
			t.Errorf("%s: asked %d times:\n%s", name, asked, r)
		}
	}
	// The routes themselves.
	seen := map[string]int{}
	s := pageFor(access.Public, "PUT", greeting, plain)
	delete(s.Rules, "GET /page")
	s.LeftOut = []LeftOut{{Routes: []string{"GET /page"}, Reason: "a test"}}
	do := s.Target.do
	s.Target.do = func(r *http.Request) exchange { seen[r.URL.Path]++; return do(r) }
	if check(s); seen["/page"] > 0 || seen["/me"] == 0 {
		t.Errorf("left out, but opened: %v", seen)
	}
}

// Redirects are never followed, so nothing is sent to another computer.
func TestRedirectIsNotFollowed(t *testing.T) {
	a, s := editor("PUT")
	a.HandleFunc("GET /page", a.in(going(func(string) bool { return true })))
	s.Routes, s.Rules["GET /page"] = append(s.Routes, "GET /page"), access.SignedIn
	s = withLogin(s, crossOrigin(anyOrigin, "GET, PUT", false)(a), "cookie")
	var hosts atomic.Pointer[[]string]
	hosts.Store(&[]string{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		list := slices.Clone(*hosts.Load())
		note(&list, r.Host)
		hosts.Store(&list)
		r.Header.Del("X-User")
		if c, err := r.Cookie("session"); err == nil {
			r.Header.Set("X-User", c.Value)
		}
		crossOrigin(anyOrigin, "GET, PUT", false)(a).ServeHTTP(w, r)
	}))
	defer server.Close()
	s.Target = Loopback(server.URL)
	r := check(s)
	if !strings.Contains(idsOf(r), openRedirect) {
		t.Errorf("want the redirect, got:\n%s", r)
	}
	if list := *hosts.Load(); !slices.Equal(list, []string{strings.TrimPrefix(server.URL, "http://")}) {
		t.Errorf("requests for %v", list)
	}
}

// Nothing that the new requests get counts for the older checks.
func TestNewRequestsAreNotObserved(t *testing.T) {
	s := around("PUT", func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Sec-Fetch-Mode") == "cors" || r.URL.Query().Has("next") {
				http.SetCookie(w, &http.Cookie{Name: "session", Value: "x"})
				w.Header().Set("Content-Type", "text/html")
			}
			h.ServeHTTP(w, r)
		})
	})
	delete(s.SkipChecks, Cookies)
	r := check(s)
	if !r.green() || !slices.Equal(r.cookieUnseen, []string{"anna", "ben"}) {
		t.Errorf("want green, got:\n%s", r)
	}
}

// A finding about CORS is shown once for all routes. One about somebody who gets in is not.
func TestNewFindingsInTheReport(t *testing.T) {
	r := check(around("PUT", crossOrigin(anyOrigin, "GET, PUT", false)))
	text := r.String()
	for _, want := range []string{
		"gohardenx: 2 broken, 0 inconclusive,",
		"\nBROKEN  GHX-CORS-01  CORS lets a foreign origin read an answer with personal data [CWE-942]\n",
		"\n\tGET /docs/{n}\n\tGET /me\n",
		"  accept:   one Exception for each route: Route is a line below, Finding is GHX-CORS-01, without Actors, and Evidence is the line above\n",
		"  repeat:   one of these with Origin: https://attacker.example, as somebody who may use it (credentials omitted)\n",
		"\nBROKEN  GHX-CORS-02  PUT /docs/{n}: CORS lets a foreign origin send a request that takes effect [CWE-942]\n  actors:   anna\n",
		"The answer to OPTIONS had allowed this origin together with the login. A browser sends",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	const line = "  new:      this attack is new in v0.2.0, so a test that was green before can fail now\n"
	if strings.Count(text, line) != 2 {
		t.Errorf("want the line %q twice in:\n%s", line, text)
	}
	if old := check(around("POST", plain)).String(); strings.Contains(old, "  new:") || !strings.Contains(old, "BROKEN") {
		t.Errorf("an old attack is called new:\n%s", old)
	}
}

func TestNewFindingsWithExceptions(t *testing.T) {
	build := func() Spec { return around("PUT", crossOrigin(anyOrigin, "GET, PUT", false)) }
	s, found := build(), check(build())
	for route, finding := range map[string]string{"GET /me": foreignRead, readIt: foreignRead, putNote: foreignWrite} {
		e := Exception{Route: route, Finding: finding, Evidence: evidenceOf(found, finding), Reason: "a test", Until: today().AddDate(0, 0, 30).Format("2006-01-02")}
		if finding == foreignWrite {
			e.Actors = []string{"anna"}
		}
		s.Exceptions = append(s.Exceptions, e)
	}
	if r := check(s); !r.green() || len(r.accepted) != 3 {
		t.Errorf("want three accepted, got:\n%s", r)
	}
	s.Exceptions = s.Exceptions[:2]
	if r := check(s); r.green() {
		t.Error("two exceptions accept three findings")
	}
}

// A baseline of an earlier version takes the findings of the new attacks once. A snapshot
// only changes in what is accepted.
func TestNewFindingsInFiles(t *testing.T) {
	inFolder(t)
	build := func() Spec {
		s := around("PUT", crossOrigin(anyOrigin, "GET, PUT", false))
		s.Baseline, s.Snapshot = baseFile, snapFile
		return s
	}
	all := catalog
	defer func() { catalog = all }()
	// The baseline of a version that did not know them.
	writeText(t, baseFile, baseline{baselineAbout, fileSchema, "2026-12-24", "2027-06-24", slices.DeleteFunc(allIDs(), func(id string) bool {
		return attackByID(id).Since != firstRelease
	}), []baselineEntry{}}.String())
	r := runFiles(t, onlyBaseline(build()), "")
	wantRed(t, r, "BROKEN  GHX-CORS-01", "there are attacks that the baseline does not know", "\tGHX-BODY-01\n\tGHX-CACHE-02\n\tGHX-CORS-01\n\tGHX-CORS-02\n\tGHX-MASS-01\n\tGHX-METHOD-01\n\tGHX-REDIRECT-01\n")
	runFiles(t, onlyBaseline(build()), "baseline")
	wantGreenFiles(t, runFiles(t, onlyBaseline(build()), ""), "3 accepted by the baseline")
	runFiles(t, build(), "snapshot")
	wantGreenFiles(t, runFiles(t, build(), ""))
	if text := readText(t, snapFile); strings.Contains(text, "OPTIONS") || strings.Count(text, foreignRead) != 2 {
		t.Errorf("snapshot:\n%s", text)
	}
}

func allIDs() []string {
	var out []string
	for _, e := range catalog {
		out = append(out, e.ID)
	}
	slices.Sort(out)
	return out
}

// The examples of the URL standard for an address and a base, as of 8 December 2026:
// https://url.spec.whatwg.org/#urls. Only the host counts here, so those without a base get
// one of another host, and those with another scheme are not valid.
func TestHostOf(t *testing.T) {
	const base = "base.example"
	for _, tt := range []struct {
		scheme, host, location, want string
	}{
		// The table of the standard.
		{"http", base, "https:example.org", "example.org"},
		{"http", base, "https://////example.com///", "example.com"},
		{"http", base, "https://example.com/././foo", "example.com"},
		{"https", "example.com", "hello:world", ""},
		{"https", "example.com", "https:example.org", "example.com"},
		{"https", "example.com", `\example\..\demo/.\`, "example.com"},
		{"https", "example.com", "example", "example.com"},
		{"http", base, "file:///C|/demo", ""},
		{"http", base, "file://loc%61lhost/", ""},
		{"http", base, "https://user:password@example.org/", "example.org"},
		{"http", base, "https://example.org/foo bar", "example.org"},
		{"http", base, "https://EXAMPLE.com/../x", "example.com"},
		{"http", base, "https://ex ample.org/", ""},
		{"http", base, "https://example.com:demo", ""},
		{"http", base, "http://[www.example.com]/", ""},
		{"http", base, "https://example.org//", "example.org"},
		{"http", base, "https://example.com/[]?[]#[]", "example.com"},
		{"http", base, "https://example/%?%#%", "example"},
		{"http", base, "https://example/%25?%25#%25", "example"},
		// From its algorithm: the states "special authority slashes", "relative slash",
		// "special authority ignore slashes", "authority", "host" and "port".
		{"http", base, "//a.example/x", "a.example"},
		{"http", base, `/\a.example`, "a.example"},
		{"http", base, `\/a.example`, "a.example"},
		{"http", base, `\\a.example`, "a.example"},
		{"http", base, `///\a.example`, "a.example"},
		{"http", base, "/\t/a.example", "a.example"},
		{"http", base, "\x01 //a.example", "a.example"},
		{"http", base, "ht\ntps://a.example", "a.example"},
		{"http", base, "http:/a.example", base},
		{"http", base, `http:/\a.example`, "a.example"},
		{"http", base, `HTTP:\\a.example`, "a.example"},
		{"http", base, "https:/a.example", "a.example"},
		{"http", base, "https://base.example@a.example/", "a.example"},
		{"http", base, "https://x@y@a.example/", "a.example"},
		{"http", base, `https://a.example\@base.example/`, "a.example"},
		{"http", base, "https://a.example?@base.example/", "a.example"},
		{"http", base, "https://a.example#@base.example/", "a.example"},
		{"http", base, "https://a.example:443/", "a.example"},
		{"http", base, "https://a.example:/", "a.example"},
		{"http", base, "https://a.example:65536/", ""},
		{"http", base, "https://%61.example/", "a.example"},
		{"http", base, "https://a%2fb.example/", ""},
		{"http", base, "https://[::1]:80/", "::1"},
		{"http", base, "https:///", ""},
		{"http", base, "", base},
		{"http", base, "?next=//a.example", base},
		{"http", base, "/path//a.example", base},
		{"http", base, "javascript:alert(1)", ""},
		{"http", base, "1http://a.example", base},
		{"http", base + ":8080", "/x", base},
	} {
		if got, valid := hostOf(tt.scheme, tt.host, tt.location); got != tt.want || valid != (tt.want != "") {
			t.Errorf("%q on %s://%s: got %q, %v, want %q", tt.location, tt.scheme, tt.host, got, valid, tt.want)
		}
	}
}

func FuzzHostOf(f *testing.F) {
	f.Add("http", "localhost", "https:a.example")
	f.Fuzz(func(t *testing.T, scheme, host, location string) {
		if name, valid := hostOf(scheme, host, location); !valid && name != "" {
			t.Errorf("%q is not valid, and has the host %q", location, name)
		}
	})
}

// Whatever LocalPath lets through, a browser stays on this site, with http.Redirect and without.
func FuzzLocalPath(f *testing.F) {
	for _, s := range append(slices.Clone(foreignForms), cleanedForm, "/a?next=//a.example", "/a/../..//a.example", "/%5ca.example", "/%2fa.example", "/;@a.example") {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, next string) {
		if !local(next) {
			return
		}
		w := httptest.NewRecorder()
		http.Redirect(w, httptest.NewRequest(http.MethodGet, "/deep/login", nil), next, http.StatusSeeOther)
		for _, to := range []string{next, w.Header().Get("Location")} {
			if at, valid := hostOf("https", "app.example", to); !valid || at != "app.example" {
				t.Errorf("%q leads to %q, %v", to, at, valid)
			}
		}
	})
}

// The last form is only tried if no other one works. So the evidence of a finding from before v0.8.0 is the same.
func TestCleanedFormComesLast(t *testing.T) {
	for name, tt := range map[string]struct {
		check func(string) bool
		tried bool
	}{"open": {func(string) bool { return true }, false}, "checked": {local, true}} {
		tried := 0
		s := pageFor(access.SignedIn, "PUT", shortening(func(s string) bool {
			if strings.HasPrefix(s, "/./") {
				tried++
			}
			return tt.check(s)
		}), plain)
		s.SkipChecks[NoStore] = "same"
		s.Requests["GET /page"] = Request{}
		if r := check(s); (tried > 0) != tt.tried || strings.Contains(r.String(), "/./") {
			t.Errorf("%s: tried %d times:\n%s", name, tried, r)
		}
	}
}

func TestForeignOrigins(t *testing.T) {
	for host, want := range map[string]string{
		"localhost":        "https://attacker.example null http://localhost.attacker.example http://attackerlocalhost",
		"app.example:8080": "https://attacker.example null http://app.example.attacker.example http://attackerapp.example:8080",
		"127.0.0.1:80":     "https://attacker.example null http://127.0.0.1.attacker.example",
		"[::1]:80":         "https://attacker.example null",
	} {
		if got := strings.Join(foreignOrigins("http", host), " "); got != want {
			t.Errorf("%s: %s", host, got)
		}
	}
}

// Without the check of an origin or of an address, the attacks notice it, and the code in
// its place must be reached by their own requests.
func init() {
	build := func(change func(off string, tr *Trace, origins, addresses *func(string) bool)) func(*testing.T, string) Spec {
		return func(_ *testing.T, off string) Spec {
			tr := &Trace{}
			origins, addresses := func(string) bool { return false }, here
			if off != "" {
				change(off, tr, &origins, &addresses)
			}
			s := pageFor(access.SignedIn, "PUT", func(w http.ResponseWriter, r *http.Request) { going(addresses)(w, r) }, func(h http.Handler) http.Handler {
				return crossOrigin(func(o string) (string, bool) { return map[bool]string{true: o}[o != "" && origins(o)], true }, "GET, PUT", false)(h)
			})
			s.SkipChecks[NoStore] = "same"
			s.Trace = tr
			return s
		}
	}
	let := func(tr *Trace, name string) func(string) bool { return func(string) bool { tr.Ran(name); return true } }
	missing := build(func(off string, tr *Trace, origins, addresses *func(string) bool) {
		switch off {
		case "origins":
			*origins = let(tr, "origins")
		case "addresses":
			*addresses = let(tr, "addresses")
		case "late":
			// It runs for ordinary requests of the actor, and nothing gets through.
			*addresses = func(s string) bool { tr.Ran("late"); return here(s) }
		}
	})
	greets := func(_ *testing.T, off string) Spec {
		return pageFor(access.Public, "PUT", func(w http.ResponseWriter, r *http.Request) {
			if off == "" {
				w.Header().Set("Cache-Control", "no-store")
			}
			greeting(w, r)
		}, plain)
	}
	for name, c := range map[string]struct {
		run   func(t *testing.T)
		green bool
		want  []string
		not   []string
	}{
		"CORS": {func(t *testing.T) {
			ProveRoutes(t, missing, withReasons(t, missing, Proof{Defence: "origins", Routes: []string{"GET /me", readIt, putNote}, Runs: []string{"origins"}})...)
		}, true, []string{"\nGUARDED  origins:", foreignRead + "  GET /me", foreignRead + "  " + readIt, foreignWrite + "  " + putNote}, []string{"UNPROVEN"}},
		"CORS, Prove": {func(t *testing.T) { Prove(t, missing, "origins") }, true, []string{"\nGUARDED  origins:", foreignRead}, nil},
		"CORS, other code": {func(t *testing.T) {
			ProveRoutes(t, missing, withReasons(t, missing, Proof{Defence: "origins", Routes: []string{"GET /me"}, Runs: []string{"addresses"}})...)
		}, false, []string{"UNPROVEN  origins: an attack succeeds without it, but did not reach the code in its place (addresses)"}, []string{"\nGUARDED"}},
		"redirect": {func(t *testing.T) {
			ProveRoutes(t, missing, withReasons(t, missing, Proof{Defence: "addresses", Routes: []string{"GET /page"}, Runs: []string{"addresses"}})...)
		}, true, []string{"\nGUARDED  addresses:", openRedirect + "  GET /page"}, []string{"UNPROVEN"}},
		"redirect, ran only for an allowed actor": {func(t *testing.T) {
			ProveRoutes(t, missing, withReasons(t, missing, Proof{Defence: "late", Routes: []string{"GET /page"}, Runs: []string{"late"}})...)
		}, false, []string{"UNPROVEN  late: no attack reached the code in its place (late)"}, []string{"UNGUARDED", "\nGUARDED"}},
		"public page, signed in": {func(t *testing.T) {
			ProveRoutes(t, greets, withReasons(t, greets, Proof{Defence: "no-store", Routes: []string{"GET /page"}})...)
		}, true, []string{"\nGUARDED  no-store:", storedPublic + "  GET /page"}, []string{"UNPROVEN"}},
	} {
		proofCases[name] = c
	}
}
