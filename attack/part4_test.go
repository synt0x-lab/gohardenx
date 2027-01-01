package attack

import (
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/gohardenx/access"
)

// Requests from other sites.

// withLogin replaces the login of a tiny application: how is the name sent?
func withLogin(s Spec, h http.Handler, how string) Spec {
	s.Actors = slices.Clone(s.Actors)
	for i := range s.Actors {
		name := s.Actors[i].Name
		s.Actors[i].Login = func() (Auth, error) {
			return func(r *http.Request) error {
				switch how {
				case "cookie":
					r.AddCookie(&http.Cookie{Name: "session", Value: name})
				case "basic":
					r.SetBasicAuth(name, "x")
				case "bearer":
					r.Header.Set("Authorization", "Bearer "+name)
				case "cookie and header": // the header proves that a script of the application sent it
					r.AddCookie(&http.Cookie{Name: "session", Value: name})
					r.Header.Set("X-Requested-With", "app")
				}
				return nil
			}, nil
		}
	}
	s.Target = Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Del("X-User")
		if c, err := r.Cookie("session"); err == nil {
			r.Header.Set("X-User", knownUser(c.Value))
		} else if name, _, ok := r.BasicAuth(); ok {
			r.Header.Set("X-User", name)
		} else if name, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
			r.Header.Set("X-User", name)
		}
		h.ServeHTTP(w, r)
	}))
	return s
}

const editDoc = "POST /docs/{n}"

// editor has documents that can be read and written.
func editor(method string) (*tiny, Spec) {
	a := newTiny()
	find := func(w http.ResponseWriter, r *http.Request) string {
		key := who(r) + "/" + r.PathValue("n")
		if _, ok := a.docs[key]; !ok {
			http.NotFound(w, r)
			return ""
		}
		return key
	}
	a.HandleFunc("GET /docs/{n}", a.in(func(w http.ResponseWriter, r *http.Request) {
		if key := find(w, r); key != "" {
			_, _ = io.WriteString(w, a.docs[key])
		}
	}))
	a.HandleFunc(method+" /docs/{n}", a.in(func(w http.ResponseWriter, r *http.Request) {
		if key := find(w, r); key != "" {
			b, _ := io.ReadAll(r.Body)
			a.docs[key] = string(b)
		}
	}))
	s := a.spec()
	s.Actors = s.Actors[:2]
	s.Routes = []string{"GET /me", method + " /docs/{n}"}
	o := s.Objects["doc"]
	o.Read, o.Missing = "GET /docs/{n}", Params{"n": "999999"}
	s.Objects["doc"] = o
	s.Rules = access.Rules{"GET /me": access.SignedIn, "GET /docs/{n}": access.Owner("doc"), method + " /docs/{n}": access.Owner("doc")}
	s.Routes = append(s.Routes, "GET /docs/{n}")
	s.Requests = map[string]Request{method + " /docs/{n}": {Body: Form(url.Values{"text": {Marker}})}}
	return a, s
}

const crossTitle = "a request that is marked as coming from another site is accepted"

func refuse(when func(r *http.Request) bool, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" && when(r) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		h.ServeHTTP(w, r)
	})
}

func TestCrossSite(t *testing.T) {
	origin, fetch := "Origin", "Sec-Fetch-Site"
	for name, tt := range map[string]struct {
		login  string
		refuse func(r *http.Request) bool
		want   string // in the line "repeat"; empty is green
	}{
		"nothing":        {"cookie", func(*http.Request) bool { return false }, "Origin: https://attacker.example, Sec-Fetch-Site: cross-site ("},
		"basic":          {"basic", func(*http.Request) bool { return false }, "Origin: https://attacker.example, Sec-Fetch-Site: cross-site ("},
		"only fetch":     {"cookie", func(r *http.Request) bool { return r.Header.Get(fetch) == "cross-site" }, "Origin: https://attacker.example ("},
		"null forgotten": {"cookie", func(r *http.Request) bool { return strings.Contains(r.Header.Get(origin), "attacker.example") }, "Origin: null ("},
		"suffix": {"cookie", func(r *http.Request) bool {
			return !strings.HasSuffix(r.Header.Get(origin), "localhost")
		}, "an Origin in the same domain, Sec-Fetch-Site: same-site ("},
		"complete": {"cookie", func(r *http.Request) bool { return r.Header.Get(origin) != "http://localhost" }, ""},
		"bearer":   {"bearer", func(*http.Request) bool { return false }, ""},
		"header":   {"cookie and header", func(r *http.Request) bool { return r.Header.Get("X-Requested-With") == "" }, ""},
		"header ignored": {"cookie and header", func(*http.Request) bool { return false },
			"Origin: https://attacker.example, Sec-Fetch-Site: cross-site ("},
	} {
		a, s := editor("POST")
		r := check(withLogin(s, refuse(tt.refuse, a), tt.login))
		if tt.want == "" {
			if !r.green() {
				t.Errorf("%s: want green, got:\n%s", name, r)
			}
			if bearer := tt.login == "bearer"; bearer != slices.Contains(r.notAmbient, editDoc) {
				t.Errorf("%s: listed %v", name, r.notAmbient)
			}
			continue
		}
		title := crossTitle
		if name == "suffix" {
			title = "from another subdomain is accepted"
		}
		if r.count(broken) != 1 || r.count(inconclusive) != 0 || !strings.Contains(r.String(), title+" [CWE-352]") || !strings.Contains(r.String(), tt.want) ||
			!strings.Contains(r.String(), "A SameSite cookie may keep a browser from sending this") {
			t.Errorf("%s: want one finding with %q, got:\n%s", name, tt.want, r)
		}
	}
	a, s := editor("POST")
	wantGreen(t, withLogin(s, http.NewCrossOriginProtection().Handler(a), "cookie"))
}

func TestSiblingOrigin(t *testing.T) {
	f := &forged{origin: sibling}
	for host, want := range map[string]string{
		"localhost": "s://attacker.localhost", "app.example.test": "s://attacker.example.test", "app.example.test:8443": "s://attacker.example.test:8443",
		"example.test": "s://attacker.example.test",
	} {
		if got := f.originFor("s", host); got != want {
			t.Errorf("%s: %s", host, got)
		}
	}
}

// Other methods, bodies and headers than a form has.
func TestCrossSiteOnlyWhatAFormSends(t *testing.T) {
	a, s := editor("PUT")
	r := check(withLogin(s, a, "cookie"))
	if !r.green() || !slices.Equal(r.preflight, []string{"PUT /docs/{n}"}) {
		t.Errorf("want green and a list, got:\n%s", r)
	}

	jsonOnly := func(r *http.Request) bool { return r.Header.Get("Content-Type") != "application/json" }
	withKey := func(r *http.Request) bool { return r.Header.Get("X-Key") == "" }
	for name, tt := range map[string]struct {
		refuse func(*http.Request) bool
		green  bool
	}{"JSON checked": {jsonOnly, true}, "header checked": {withKey, true}, "nothing checked": {func(*http.Request) bool { return false }, false}} {
		a, s := editor("POST")
		kinds := map[string]bool{}
		s.Requests[editDoc] = Request{Body: JSON(Marker), Header: map[string]string{"X-Key": "1", "Accept-Language": "en"}}
		r := check(withLogin(s, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			newer := r.Method == http.MethodGet || r.Method == http.MethodOptions // those of GHX-CORS-01 and GHX-CORS-02
			if r.Header.Get("Origin") == crossSite && !newer {
				kinds[r.Header.Get("Content-Type")+r.Header.Get("X-Key")+r.Header.Get("Accept-Language")] = true
			}
			refuse(tt.refuse, a).ServeHTTP(w, r)
		}), "cookie"))
		if r.green() != tt.green || !tt.green && r.count(broken) != 1 {
			t.Errorf("%s: got:\n%s", name, r)
		}
		if !maps.Equal(kinds, map[string]bool{"text/plainen": true}) {
			t.Errorf("%s: sent %v", name, kinds)
		}
	}
}

// No object shows what happened.
func TestCrossSiteWithoutObject(t *testing.T) {
	const save = "POST /save"
	for name, tt := range map[string]struct {
		status int // of the answer to the other site
		shows  string
		want   verdict
	}{
		"refused": {403, "", held}, "nobody knows": {200, "", inconclusive}, "text": {200, "saved", broken}, "crash": {500, "saved", inconclusive},
		"without the text": {202, "saved", held},
	} {
		a := newTiny()
		a.HandleFunc(save, a.in(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Origin") != "http://localhost" {
				w.WriteHeader(tt.status)
				if tt.status == 202 || tt.status == 500 {
					return
				}
			}
			_, _ = io.WriteString(w, "saved")
		}))
		s := a.spec()
		s.Routes = a.Routes()
		s.Rules[save] = access.SignedIn
		s.Requests[save] = Request{Shows: tt.shows}
		r := check(withLogin(s, a, "cookie"))
		if tt.want == held && !r.green() || tt.want != held && (r.count(tt.want) != 1 || len(r.findings) != 1) {
			t.Errorf("%s: want %s, got:\n%s", name, tt.want, r)
		}
	}
	// A public form, such as the login, has nobody to act for.
	a := newTiny()
	a.HandleFunc(save, func(http.ResponseWriter, *http.Request) {})
	s := a.spec()
	s.Routes = a.Routes()
	s.Rules[save] = access.Public
	r := check(withLogin(s, a, "cookie"))
	if !r.green() || !slices.Equal(r.publicWrite, []string{save}) {
		t.Errorf("want green and a list, got:\n%s", r)
	}
}

// The form has a token, and nothing looks at Origin.
func TestCrossSiteWithToken(t *testing.T) {
	const fields = "csrf"
	for name, tt := range map[string]struct {
		good func(token, user string) bool
		want string
	}{
		"complete":      {func(token, user string) bool { return token == "of-"+user }, ""},
		"not looked at": {func(string, string) bool { return true }, "Sec-Fetch-Site: cross-site ("},
		"of anybody":    {func(token, _ string) bool { return strings.HasPrefix(token, "of-") }, "the CSRF token of somebody else ("},
	} {
		for _, header := range []string{"", "X-Csrf"} {
			a, s := editor("POST")
			a.HandleFunc("GET /form", a.in(func(w http.ResponseWriter, r *http.Request) {
				http.SetCookie(w, &http.Cookie{Name: "form", Value: "1"})
				_, _ = fmt.Fprintf(w, "<input name=csrf value=of-%s>", who(r))
			}))
			s.Requests[editDoc] = Request{Body: Body{ContentType: formType, Data: "text=" + Marker},
				Token: Token{From: "GET /form", Field: fields, Header: header, FromFor: map[string]string{Anonymous: ""}}}
			withoutCookie := 0
			r := check(withLogin(s, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "POST" {
					body, _ := io.ReadAll(r.Body)
					v, _ := url.ParseQuery(string(body))
					token := v.Get(fields)
					if header != "" {
						token = r.Header.Get(header)
					}
					if _, err := r.Cookie("form"); err != nil && who(r) != "" {
						withoutCookie++
					}
					if !tt.good(token, who(r)) {
						w.WriteHeader(http.StatusForbidden)
						return
					}
					r.Body = io.NopCloser(strings.NewReader(string(body)))
				}
				a.ServeHTTP(w, r)
			}), "cookie"))
			want := tt.want
			if header != "" && name == "of anybody" {
				want = "" // nobody can send a header from another site
			}
			if want == "" && !r.green() || want != "" && (r.count(broken) != 1 || len(r.findings) != 1 || !strings.Contains(r.String(), want)) {
				t.Errorf("%s, header %q: want %q, got:\n%s", name, header, want, r)
			}
			if withoutCookie > 0 {
				t.Errorf("%s: the cookie of the form is missing", name)
			}
			if strings.Contains(r.String(), "of-") {
				t.Error("the report shows a token")
			}
		}
	}
}

// A GET that writes.

const openDoc = "GET /docs/{n}/open"

// opened has a page that does something with the document, which Read shows.
func opened(open func(state map[string]string, key string)) Spec {
	a, s := editor("POST")
	state := map[string]string{}
	a.HandleFunc("GET /show/{n}", a.in(func(w http.ResponseWriter, r *http.Request) {
		key := who(r) + "/" + r.PathValue("n")
		text, ok := a.docs[key]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = fmt.Fprintf(w, "<p>%s</p>%s", text, state[key])
	}))
	a.HandleFunc(openDoc, a.in(func(w http.ResponseWriter, r *http.Request) {
		key := who(r) + "/" + r.PathValue("n")
		if _, ok := a.docs[key]; !ok {
			http.NotFound(w, r)
			return
		}
		open(state, key)
		_, _ = io.WriteString(w, a.docs[key])
	}))
	o := s.Objects["doc"]
	o.Read = "GET /show/{n}"
	s.Objects["doc"] = o
	s.Routes = []string{"GET /me", "GET /show/{n}", openDoc}
	s.Rules = access.Rules{"GET /me": access.SignedIn, "GET /show/{n}": access.Owner("doc"), openDoc: access.Owner("doc")}
	s.Requests = map[string]Request{}
	return s
}

func TestLinkChangesObject(t *testing.T) {
	n := 0
	count := func(format string) func(map[string]string, string) {
		return func(state map[string]string, key string) { n++; state[key] = fmt.Sprintf(format, n) }
	}
	const text, numbers = "a GET request changes the object [CWE-352]", "a GET request changes numbers or times"
	for name, tt := range map[string]struct {
		open           func(map[string]string, string)
		undeclared     string // empty is green
		declared       string
		counts, unseen bool
	}{
		"nothing":        {func(map[string]string, string) {}, "", "", false, true},
		"cancel":         {func(s map[string]string, key string) { s[key] = "cancelled" }, text, text, false, false},
		"cancel at":      {func(s map[string]string, key string) { s[key] = "cancelled at 10:15" }, text, text, false, false},
		"views":          {count("%d views"), numbers, "", true, false},
		"last opened":    {func(s map[string]string, key string) { s[key] = "last opened Wed, 23 Dec 2026 10:15:03 GMT" }, numbers, "", true, false},
		"ISO":            {func(s map[string]string, key string) { s[key] = "2026-12-23T10:15:03Z" }, numbers, "", true, false},
		"count and more": {count("%d views, archived"), text, text, false, false},
	} {
		s := opened(tt.open)
		for _, declared := range []bool{false, true} {
			s.Requests[openDoc] = Request{CountsViews: declared}
			want := tt.undeclared
			if declared {
				want = tt.declared
			}
			r := check(s)
			if want == "" && !r.green() || want != "" && (len(r.findings) != 1 || !strings.Contains(r.String(), want)) {
				t.Errorf("%s, declared %v: want %q, got:\n%s", name, declared, want, r)
			}
			if got := slices.Contains(r.countsViews, openDoc); got != (declared && tt.counts) {
				t.Errorf("%s, declared %v: listed as a counter: %v", name, declared, got)
			}
			if got := slices.Contains(r.countsNothing, openDoc); got != (declared && tt.unseen) {
				t.Errorf("%s, declared %v: listed as unused: %v", name, declared, got)
			}
		}
	}
	r := check(opened(func(map[string]string, string) {}))
	if !slices.Equal(r.getUnchecked, []string{"GET /me"}) {
		t.Errorf("not checked: %v", r.getUnchecked)
	}
}

func TestNumbersOnly(t *testing.T) {
	for _, tt := range []struct {
		before, after string
		want          bool
	}{
		{"0 views", "1 view", true}, {"never", "2026-12-23 10:15", true}, {"last: never", "last: just now", true}, {"5 minutes ago", "now", true},
		{"draft", "final", false}, {"draft-1", "draft-2", true}, {"open", "open, closed", false}, {"state: 1", "state: 2", true}, {"a 1", "b 2", false},
		{"", "x", false}, {"nyitott", "lezárt", false},
	} {
		w := &watch{before: exchange{body: tt.before}, after: exchange{body: tt.after}}
		if got := w.numbersOnly(); got != tt.want {
			t.Errorf("%q to %q: %v", tt.before, tt.after, got)
		}
	}
	// A random word changes without the request too.
	noise := []*watch{{before: exchange{body: "abc 1"}, after: exchange{body: "def 1"}}}
	if w := (&watch{before: exchange{body: "ghi 1"}, after: exchange{body: "jkl 2"}, idles: noise}); !w.numbersOnly() {
		t.Error("the noise counts")
	}
	if w := (&watch{before: exchange{status: 200}, after: exchange{status: 404}}); w.numbersOnly() {
		t.Error("a status is a number")
	}
}

// Lists.

const listDocs = "GET /all"

// lister shows documents in a list; filter says which.
func lister(filter func(reader, key string) bool, text func(string) string) Spec {
	a, s := editor("POST")
	a.HandleFunc(listDocs, a.in(func(w http.ResponseWriter, r *http.Request) {
		for _, key := range sortedKeys(a.docs) {
			if filter(who(r), key) {
				_, _ = io.WriteString(w, text(a.docs[key])+"\n")
			}
		}
	}))
	s.Routes = append(a.Routes()[:0:0], "GET /me", listDocs)
	s.Rules = access.Rules{"GET /me": access.SignedIn, listDocs: access.SignedIn, "GET /docs/{n}": access.Owner("doc")}
	s.Routes = append(s.Routes, "GET /docs/{n}")
	s.Requests = map[string]Request{}
	return s
}

func TestLists(t *testing.T) {
	own := func(reader, key string) bool { return strings.HasPrefix(key, reader+"/") }
	all := func(string, string) bool { return true }
	plain := func(s string) string { return s }
	const title = "GET /all: a list shows an object of another user [CWE-639]"
	for name, tt := range map[string]struct {
		s                Spec
		found, unchecked bool
	}{
		"own":         {lister(own, plain), false, false},
		"all":         {lister(all, plain), true, false},
		"only others": {lister(func(reader, key string) bool { return !own(reader, key) }, plain), true, false},
		"nothing":     {lister(func(string, string) bool { return false }, plain), false, true},
		"no marker":   {lister(all, func(string) string { return "a document" }), false, true},
	} {
		r := check(tt.s)
		if tt.found != strings.Contains(r.String(), title) || !tt.found && !r.green() || tt.found && len(r.findings) != 1 {
			t.Errorf("%s: got:\n%s", name, r)
		}
		if slices.Contains(r.listUnchecked, listDocs) != tt.unchecked {
			t.Errorf("%s: not checked: %v", name, r.listUnchecked)
		}
	}

	// The rule of the Read route lets an administrator see everything.
	s := lister(func(reader, key string) bool { return reader == "root" || own(reader, key) }, plain)
	s.Actors = append(s.Actors, newTiny().spec().Actors[2])
	r := check(s)
	if len(r.findings) != 1 || !slices.Equal(r.findings[0].actors, []string{"root"}) {
		t.Errorf("want root only, got:\n%s", r)
	}
	s.Rules["GET /docs/{n}"] = access.AnyOf(access.Owner("doc"), access.Roles("admin"))
	s.Routes = []string{"GET /me", listDocs}
	r = check(s)
	if strings.Contains(r.String(), title) {
		t.Errorf("an administrator may see it:\n%s", r)
	}

	// Without a rule for Read, nobody knows who may see what.
	s = lister(all, plain)
	delete(s.Rules, "GET /docs/{n}")
	s.Routes = []string{"GET /me", listDocs}
	if r := check(s); !r.green() || !slices.Equal(r.listNoRule, []string{"doc"}) {
		t.Errorf("want green and a list, got:\n%s", r)
	}
}

// Answers.

// page answers with these headers; the others are complete.
func answering(change func(route string, h http.Header), https bool) Spec {
	a := newTiny()
	html := func(status int, text func(r *http.Request) string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(status)
			_, _ = io.WriteString(w, text(r))
		}
	}
	a.HandleFunc("GET /page", a.in(html(200, func(*http.Request) string { return "<p>hello" })))
	a.HandleFunc("GET /json", a.in(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, "{}")
	}))
	a.HandleFunc("POST /login", func(w http.ResponseWriter, _ *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "other", Value: "1"}) // not the session
		http.SetCookie(w, &http.Cookie{Name: "session", MaxAge: -1})
	})
	s := a.spec()
	s.NotChecked = nil
	s.Routes = a.Routes()
	for _, p := range []string{"GET /page", "GET /json"} {
		s.Rules[p] = access.SignedIn
	}
	s.Rules["POST /login"] = access.Public
	s = withLogin(s, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "private, No-Store")
		if r.URL.Path == "/login" {
			h.Add("Set-Cookie", "session=secret-value; HttpOnly; Secure; SameSite=Lax")
		}
		change(r.Method+" "+r.URL.Path, h)
		a.ServeHTTP(w, r)
	}), "cookie")
	if https {
		s.Target = s.Target.WithHTTPS()
	}
	return s
}

func TestAnswers(t *testing.T) {
	set := func(route, name, value string) func(string, http.Header) {
		return func(at string, h http.Header) {
			if (route == "" || at == route) && h.Get(name) != "" {
				h.Set(name, value)
			}
		}
	}
	const framed, scripts = "an HTML page can be shown inside another site", "an HTML page has no Content-Security-Policy that limits scripts"
	for name, tt := range map[string]struct {
		change func(string, http.Header)
		want   []string // titles; none is green
		routes string
	}{
		"complete": {func(string, http.Header) {}, nil, ""},
		"JSON needs little": {func(at string, h http.Header) {
			if at != "GET /page" {
				h.Del("Content-Security-Policy")
				h.Del("Referrer-Policy")
			}
		}, nil, ""},
		"sniff":        {set("GET /json", "X-Content-Type-Options", "sniff"), []string{"an answer has no X-Content-Type-Options: nosniff [CWE-693]"}, "\n\tGET /json\n"},
		"sniff all":    {set("", "X-Content-Type-Options", ""), []string{"an answer has no X-Content-Type-Options: nosniff [CWE-693]"}, "\n\tGET /json\n\tGET /me\n\tGET /page\n"},
		"no policy":    {set("GET /page", "Content-Security-Policy", ""), []string{framed + " [CWE-1021]", scripts + " [CWE-693]"}, "\n\tGET /page\n"},
		"only frames":  {set("", "Content-Security-Policy", "frame-ancestors 'self'"), []string{scripts}, "\n\tGET /page\n"},
		"only scripts": {set("", "Content-Security-Policy", "script-src 'self'"), []string{framed}, "\n\tGET /page\n"},
		"any frame":    {set("", "Content-Security-Policy", "default-src 'self'; frame-ancestors *"), []string{framed}, "\n\tGET /page\n"},
		"policy later": {set("", "Content-Security-Policy", "img-src *, default-src 'self'; frame-ancestors 'self'"), nil, ""},
		"old header": {func(_ string, h http.Header) {
			h.Set("Content-Security-Policy", "default-src 'self'")
			h.Set("X-Frame-Options", "sameorigin")
		}, nil, ""},
		"old header overruled": {func(_ string, h http.Header) {
			h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors https:")
			h.Set("X-Frame-Options", "DENY")
		}, []string{framed}, "\n\tGET /page\n"},
		"report only": {func(_ string, h http.Header) {
			h.Set("Content-Security-Policy-Report-Only", h.Get("Content-Security-Policy"))
			h.Del("Content-Security-Policy")
		}, []string{framed, scripts}, "\n\tGET /page\n"},
		"referrer":        {set("", "Referrer-Policy", "unsafe-url"), []string{"an HTML page has no Referrer-Policy [CWE-200]"}, "\n\tGET /page\n"},
		"stored":          {set("", "Cache-Control", "no-cache"), []string{"an answer with personal data may be stored [CWE-525]"}, "\n\tGET /me\n"},
		"cookie HttpOnly": {set("", "Set-Cookie", "session=secret-value; Secure; SameSite=Strict"), []string{"the session cookie has no HttpOnly [CWE-1004]"}, "\n\tPOST /login\n"},
		"cookie Secure":   {set("", "Set-Cookie", "session=secret-value; HttpOnly; SameSite=Lax"), []string{"the session cookie has no Secure [CWE-614]"}, "\n\tPOST /login\n"},
		"cookie SameSite": {set("", "Set-Cookie", "session=secret-value; HttpOnly; Secure; SameSite=None"), []string{"the session cookie has no SameSite [CWE-1275]"}, "\n\tPOST /login\n"},
	} {
		r := check(answering(tt.change, true))
		text := r.String()
		if len(tt.want) == 0 && !r.green() || r.count(broken) != len(tt.want) || r.count(inconclusive) != 0 || !strings.Contains(text, tt.routes) {
			t.Errorf("%s: want %q on %q, got:\n%s", name, tt.want, tt.routes, text)
		}
		for _, w := range tt.want {
			if !strings.Contains(text, "  "+w) {
				t.Errorf("%s: missing %q in:\n%s", name, w, text)
			}
		}
		if strings.Contains(text, "secret-value") {
			t.Error("the report shows a cookie")
		}
	}
}

func TestSessionCookie(t *testing.T) {
	bare := func(_ string, h http.Header) {
		if h.Get("Set-Cookie") != "" {
			h.Set("Set-Cookie", "session=x; HttpOnly; SameSite=Lax")
		}
	}
	// Without HTTPS, nobody can say that Secure is missing.
	if r := check(answering(bare, false)); !r.green() || !slices.Equal(r.notSecure, []string{"POST /login"}) {
		t.Errorf("want green and a list, got:\n%s", r)
	}
	// Nothing sets the cookie.
	r := check(answering(func(_ string, h http.Header) { h.Del("Set-Cookie") }, true))
	if !r.green() || !slices.Equal(r.cookieUnseen, []string{"anna", "ben", "root"}) {
		t.Errorf("want green and a list, got:\n%s", r)
	}
	// A cookie that is not needed for the login may be readable, as one with a CSRF
	// token is.
	s := answering(func(_ string, h http.Header) {
		if h.Get("Set-Cookie") != "" {
			h.Add("Set-Cookie", "token=x; Secure; SameSite=Lax")
		}
	}, true)
	for i := range s.Actors {
		login := s.Actors[i].Login
		s.Actors[i].Login = func() (Auth, error) {
			auth, err := login()
			return func(r *http.Request) error { r.AddCookie(&http.Cookie{Name: "token", Value: "x"}); return auth(r) }, err
		}
	}
	wantGreen(t, s)
}

func TestNotChecked(t *testing.T) {
	bare := func(_ string, h http.Header) { clear(h) }
	s := answering(bare, true)
	s.NotChecked = []NotChecked{{Headers, "nginx"}, {Cookies, "the\nold client"}, {NoStore, "nginx"}}
	r := check(s)
	if want := []string{"X-Content-Type-Options: nginx", "X-Frame-Options: nginx", "Content-Security-Policy: nginx", "Referrer-Policy: nginx", "no-store: nginx", "cookies: the old client"}; !r.green() ||
		!slices.Equal(r.skipped, want) || len(r.skippedGood) != 0 || len(r.cookieUnseen) != 0 {
		t.Errorf("want green and %q, got:\n%s", want, r)
	}
	// One header, in any spelling. The others still count.
	s.NotChecked = []NotChecked{{"referrer-policy", "nginx"}}
	if r := check(s); strings.Contains(r.String(), "an HTML page has no Referrer-Policy") || r.count(broken) != 4 {
		t.Errorf("want four findings, got:\n%s", r)
	}
	// Every answer has what is skipped.
	s = answering(func(string, http.Header) {}, true)
	s.NotChecked = []NotChecked{{"Referrer-Policy", "nginx"}, {Cookies, "x"}}
	if r := check(s); !r.green() || !slices.Equal(r.skippedGood, []string{"Referrer-Policy", Cookies}) {
		t.Errorf("want green and a list, got:\n%s", r)
	}
	for title, checks := range map[string][]NotChecked{
		"NotChecked has an unknown Check":           {{"Server", "x"}},
		"NotChecked has no reason for headers":      {{Headers, " \n"}},
		"NotChecked has no reason for GroupMembers": {{GroupMembers, ""}},
		"NotChecked has Referrer-Policy twice":      {{"Referrer-Policy", "nginx"}, {"referrer-policy", "the old client"}},
	} {
		s.NotChecked = checks
		wantProblem(t, s, "the spec is incomplete: "+title)
	}
}

// An exception for one route leaves the others red.
func TestExceptionForOneAnswer(t *testing.T) {
	onDay(t, "2027-01-01 12:00:00")
	s := answering(func(_ string, h http.Header) { h.Del("X-Content-Type-Options") }, true)
	accept := func(route string) Exception {
		return Exception{Route: route, ID: noSniff, Reason: "x", Until: "2027-01-31"}
	}
	s.Exceptions = []Exception{accept("GET /json")}
	r := check(s)
	if text := r.String(); r.count(broken) != 1 || r.count(inconclusive) != 0 || len(r.accepted) != 1 || !strings.Contains(text, "\n\tGET /me\n\tGET /page\n") ||
		!strings.Contains(text, "ACCEPTED for now\nBROKEN  GHX-HEADER-01  GET /json: an answer has no X-Content-Type-Options") || !slices.Equal(r.brokenBy(), []string{"GET /me", "GET /page"}) {
		t.Errorf("want two routes left, got:\n%s", r)
	}
	s.Exceptions = append(s.Exceptions, accept("GET /me"), accept("GET /page"))
	wantGreen(t, s)
	onDay(t, "2027-03-01 12:00:00")
	if r := check(s); r.count(broken) != 3 || !strings.Contains(r.String(), "expired:  2027-01-31") {
		t.Errorf("want all red again, got:\n%s", r)
	}
}

// A page for everybody may be stored, and a static file is not personal.
func TestPublicPageMayBeStored(t *testing.T) {
	a := newTiny()
	a.HandleFunc("GET /public/{n}", func(w http.ResponseWriter, r *http.Request) {
		for key, text := range a.docs {
			if strings.HasSuffix(key, "/"+r.PathValue("n")) {
				_, _ = io.WriteString(w, text)
			}
		}
	})
	a.HandleFunc("GET /style.css", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "p{}") })
	s := a.spec()
	s.NotChecked = []NotChecked{{Headers, "x"}}
	s.Routes = []string{"GET /public/{n}", "GET /style.css"}
	s.Rules = access.Rules{"GET /public/{n}": access.Public.On("doc"), "GET /style.css": access.Public}
	s.Target = Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/me" {
			w.Header().Set("Cache-Control", "no-store")
		}
		a.ServeHTTP(w, r)
	}))
	o := s.Objects["doc"]
	o.Read = "GET /public/{n}"
	s.Objects["doc"] = o
	wantGreen(t, s)
}

// The page of a document does not name the reader, but it is personal.
func TestPersonalPageIsStored(t *testing.T) {
	a, s := editor("POST")
	s.NotChecked = []NotChecked{{Headers, "x"}}
	s.Target = Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/me" {
			w.Header().Set("Cache-Control", "no-store")
		}
		a.ServeHTTP(w, r)
	}))
	r := check(s)
	if r.count(broken) != 1 || !slices.Equal(r.brokenBy(), []string{"GET /docs/{n}"}) || !strings.Contains(r.String(), "personal data may be stored") {
		t.Errorf("want the page of the document, got:\n%s", r)
	}
}

// An ID with a space covers several pieces. The answers are the same as they are.
func TestSameAnswersWithIDInTheText(t *testing.T) {
	answer := func(id string) []outcome {
		o := outcome{exchange: exchange{status: 404, body: "no new note here"}, params: Params{"n": id}}
		return []outcome{o, o}
	}
	if compareAnswers(answer("new note"), answer("0")) != alike {
		t.Error("equal answers differ")
	}
}

// The login that looked at one list is not used on the next.
func TestListLoginIsNotReusedOnOtherRoutes(t *testing.T) {
	a, s := editor("POST")
	page := a.in(func(w http.ResponseWriter, r *http.Request) {
		for _, key := range sortedKeys(a.docs) {
			if strings.HasPrefix(key, who(r)+"/") {
				_, _ = io.WriteString(w, a.docs[key]+"\n")
			}
		}
	})
	at := map[string]string{} // login to page
	for _, path := range []string{"/list-a", "/list-b", "/list-c"} {
		a.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
			id := r.Header.Get("X-Session")
			if id != "" && at[id] != "" && at[id] != path {
				t.Errorf("login %s went from %s to %s", id, at[id], path)
			}
			at[id] = path
			page(w, r)
		})
		s.Routes = append(s.Routes, "GET "+path)
		s.Rules["GET "+path] = access.SignedIn
	}
	signed(s)
	wantGreen(t, s)
}

// Each cookie is enough for the login, or none can be told.
func TestSeveralCookies(t *testing.T) {
	run := func(known func(a, b, c bool) bool) *report {
		s := answering(func(_ string, h http.Header) {
			if h.Get("Set-Cookie") != "" {
				h.Set("Set-Cookie", "a=x")
				h.Add("Set-Cookie", "theme=x")
			}
		}, false)
		for i := range s.Actors {
			name := s.Actors[i].Name
			s.Actors[i].Login = func() (Auth, error) {
				return func(r *http.Request) error {
					for _, c := range []string{"a", "b", "c", "theme"} {
						r.AddCookie(&http.Cookie{Name: c, Value: name})
					}
					return nil
				}, nil
			}
		}
		inner := s.Target.do
		s.Target.do = func(r *http.Request) exchange {
			has := map[string]bool{}
			for _, c := range r.Cookies() {
				has[c.Name] = true
				if c.Name == "theme" {
					r.Header.Set("Cookie", r.Header.Get("Cookie")+"; session="+c.Value)
				}
			}
			if !known(has["a"], has["b"], has["c"]) {
				r.Header.Del("Cookie")
			} else if !has["theme"] {
				c := r.Cookies()[0]
				r.AddCookie(&http.Cookie{Name: "session", Value: c.Value})
			}
			return inner(r)
		}
		return check(s)
	}
	if r := run(func(a, b, c bool) bool { return a || b || c }); r.count(broken) != 2 || !strings.Contains(r.String(), "the session cookie has no HttpOnly") {
		t.Errorf("want two flags of a, got:\n%s", r)
	} else if len(r.cookieUnknown) != 0 {
		t.Errorf("a cookie was recognized, but the report says none was:\n%s", r)
	}
	if r := run(func(a, b, _ bool) bool { return a && b }); r.count(broken) != 2 {
		t.Errorf("a is needed, but not enough: want two flags, got:\n%s", r)
	}
	// Any two of three.
	two := func(a, b, c bool) bool { return a && b || b && c || a && c }
	if r := run(two); !r.green() || !slices.Equal(r.cookieUnknown, []string{"anna", "ben", "root"}) || !strings.Contains(r.String(), "was not recognized") {
		t.Errorf("want green and a list, got:\n%s", r)
	}
	// The login is in a header. The cookie has nothing to do with it.
	s := newTiny().spec()
	for i := range s.Actors {
		login := s.Actors[i].Login
		s.Actors[i].Login = func() (Auth, error) {
			auth, err := login()
			return func(r *http.Request) error { r.AddCookie(&http.Cookie{Name: "theme", Value: "dark"}); return auth(r) }, err
		}
	}
	if r := check(s); len(r.cookieUnknown) != 0 || len(r.cookieUnseen) != 0 {
		t.Errorf("no cookie belongs to the login, got:\n%s", r)
	}
}

func TestExpiresAllowsStoring(t *testing.T) {
	now := time.Now().UTC()
	for expires, want := range map[string]bool{
		"": false, "0": false, "-1": false,
		now.Add(-time.Hour).Format(http.TimeFormat): false,
		now.Add(time.Hour).Format(http.TimeFormat):  true,
	} {
		h := http.Header{}
		if expires != "" {
			h.Set("Expires", expires)
		}
		if got := storable(403, h); got != want {
			t.Errorf("a 403 with Expires %q: storable is %v", expires, got)
		}
		if !storable(404, h) {
			t.Errorf("a 404 with Expires %q may be stored without being asked", expires)
		}
	}
}

func TestStoredErrorPages(t *testing.T) {
	for name, tt := range map[string]struct {
		status int
		header string // Cache-Control
		text   string
		stored bool
	}{
		"missing": {404, "", "Nothing here, I am ben!", true}, "missing, no-store": {404, "no-store", "Nothing here, I am ben!", false},
		"forbidden": {403, "", "Not for you, I am ben!", false}, "forbidden, kept": {403, "max-age=60", "Not for you, I am ben!", true},
		"nameless": {404, "", "Nothing here", false},
	} {
		a := newTiny()
		a.HandleFunc("GET /report", a.in(func(w http.ResponseWriter, r *http.Request) {
			if who(r) == "root" {
				_, _ = io.WriteString(w, "report")
				return
			}
			if tt.header != "" {
				w.Header().Set("Cache-Control", tt.header)
			}
			w.WriteHeader(tt.status)
			_, _ = io.WriteString(w, tt.text)
		}))
		s := a.spec()
		s.NotChecked = []NotChecked{{Headers, "x"}}
		s.Routes = []string{"GET /report"}
		s.Rules = access.Rules{"GET /report": access.Roles("admin")}
		s.Requests["GET /report"] = Request{Shows: "report"}
		r := check(s)
		found := slices.ContainsFunc(r.findings, func(f *finding) bool { return f.route == "GET /report" })
		if found != tt.stored {
			t.Errorf("%s: got:\n%s", name, r)
		}
	}
	// An error page that repeats the address names nobody.
	a := newTiny()
	r := &runner{spec: a.spec(), answers: answers{checks: map[string]*tally{}}}
	p, _ := parsePattern("GET /users/{mail}")
	seen := exchange{status: 404, header: http.Header{}, body: "no page /users/I am ben! here"}
	r.observe(session{actor: &r.spec.Actors[1]}, p, Params{"mail": "I am ben!"}, seen)
	if r.answers.checks[NoStore] != nil {
		t.Error("the address counts as personal")
	}
}

// Only the administrator's visit changes something, not that of the owner.
func TestLinkOfAnotherAllowedActor(t *testing.T) {
	a, s := editor("POST")
	state := map[string]string{}
	find := func(n string) string {
		for key := range a.docs {
			if strings.HasSuffix(key, "/"+n) {
				return key
			}
		}
		return ""
	}
	page := func(changes bool) http.HandlerFunc {
		return a.in(func(w http.ResponseWriter, r *http.Request) {
			key := find(r.PathValue("n"))
			if key == "" || who(r) != "root" && !strings.HasPrefix(key, who(r)+"/") {
				http.NotFound(w, r)
				return
			}
			if changes && who(r) == "root" {
				state[key] = "reviewed"
			}
			_, _ = io.WriteString(w, a.docs[key]+" "+state[key])
		})
	}
	a.HandleFunc("GET /show/{n}", page(false))
	a.HandleFunc(openDoc, page(true))
	o := s.Objects["doc"]
	o.Read = "GET /show/{n}"
	s.Objects["doc"] = o
	s.Actors = append(s.Actors, newTiny().spec().Actors[2])
	rule := access.AnyOf(access.Owner("doc"), access.Roles("admin"))
	s.Routes, s.Requests = []string{"GET /me", "GET /show/{n}", openDoc}, nil
	s.Rules = access.Rules{"GET /me": access.SignedIn, "GET /show/{n}": rule, openDoc: rule}
	r := check(s)
	if len(r.findings) != 1 || r.findings[0].title != "a GET request changes the object" || !slices.Equal(r.findings[0].actors, []string{"root"}) {
		t.Errorf("want root only, got:\n%s", r)
	}
}

// What shows the loss of a defence, and what does not.
func TestProofs(t *testing.T) {
	const sniff = "an answer has no X-Content-Type-Options: nosniff"
	complete := check(answering(func(string, http.Header) {}, true))
	for name, tt := range map[string]struct {
		change func(string, http.Header)
		want   []string
	}{
		"nothing": {func(string, http.Header) {}, nil},
		"header": {func(_ string, h http.Header) { h.Del("X-Content-Type-Options") },
			[]string{"GHX-HEADER-01  GET /me: " + sniff, "GHX-HEADER-01  GET /json: " + sniff, "GHX-HEADER-01  GET /page: " + sniff}},
		"header of one route": {func(at string, h http.Header) {
			if at == "GET /json" {
				h.Del("X-Content-Type-Options")
			}
		}, []string{"GHX-HEADER-01  GET /json: " + sniff}},
		"flags": {func(_ string, h http.Header) {
			if h.Get("Set-Cookie") != "" {
				h.Set("Set-Cookie", "session=x; Secure; SameSite=Lax")
			}
		}, []string{"GHX-COOKIE-01  POST /login: the session cookie has no HttpOnly"}},
	} {
		r := check(answering(tt.change, true))
		got := r.proofs(complete)
		slices.Sort(got)
		slices.Sort(tt.want)
		if !slices.Equal(got, tt.want) {
			t.Errorf("%s: got %q, want %q", name, got, tt.want)
		}
	}
	at := func(status int) seenAnswer { return seenAnswer{"GET /a", status} }
	for name, tt := range map[string]struct {
		status        int
		before, after []seenAnswer
		want          bool
	}{
		"lost": {200, []seenAnswer{at(200)}, nil, true}, "new status": {500, []seenAnswer{at(200)}, nil, false}, "never had it": {200, nil, nil, false},
		"error page": {404, []seenAnswer{at(404)}, nil, false}, "others still have it": {200, []seenAnswer{at(200)}, []seenAnswer{at(200)}, false},
	} {
		r := &report{good: map[string][]seenAnswer{"x": tt.after}}
		r.add(finding{verdict: broken, perRoute: true, route: "GET /a", id: "x"}, "", "", tt.status)
		if got := len(r.proofs(&report{good: map[string][]seenAnswer{"x": tt.before}})) > 0; got != tt.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	for name, f := range map[string]finding{
		"accepted":       {verdict: broken},
		"not attacked":   {verdict: broken, coverage: true},
		"cannot be told": {verdict: inconclusive},
	} {
		r := &report{}
		f.route, f.id = "GET /a", "x"
		if name == "accepted" {
			r.exceptions = []Exception{{Route: "GET /a", ID: "x"}}
		}
		r.add(f, "", "", 200)
		if got := r.proofs(&report{}); len(got) != 0 {
			t.Errorf("%s: %q", name, got)
		}
	}
}
