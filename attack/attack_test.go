package attack

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/route"
)

// tiny is an application whose credentials are just the name in a header. The
// sample in examples/notes has real sessions; this one is for odd routes.
type tiny struct {
	route.Mux
	docs map[string]string // "owner/n" to text
	n    int
}

func who(r *http.Request) string { return r.Header.Get("X-User") }

func newTiny() *tiny {
	a := &tiny{docs: map[string]string{}}
	a.HandleFunc("GET /me", a.in(func(w http.ResponseWriter, r *http.Request) { _, _ = fmt.Fprintf(w, "I am %s!", who(r)) }))
	return a
}

func (a *tiny) in(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if who(r) == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		h(w, r)
	}
}

func (a *tiny) spec() Spec {
	actor := func(name, role string) Actor {
		return Actor{Name: name, Role: role, Sees: "I am " + name + "!", Login: func() (Auth, error) {
			return func(r *http.Request) error { r.Header.Set("X-User", name); return nil }, nil
		}}
	}
	return Spec{
		NotChecked: []NotChecked{{Headers, "not what these tests are about"}, {Cookies, "same"}, {NoStore, "same"}},
		Target:     Handler(a), Routes: a.Routes(), LoginCheck: "GET /me",
		Actors:   []Actor{actor("anna", "user"), actor("ben", "user"), actor("root", "admin")},
		Rules:    access.Rules{"GET /me": access.SignedIn},
		Requests: map[string]Request{},
		Objects: map[string]Object{"doc": {
			New: func(owner, marker string) (Params, error) {
				a.n++
				p := Params{"space": owner, "n": fmt.Sprint(a.n), Tail: fmt.Sprintf("%s/%d", owner, a.n)}
				a.docs[p[Tail]] = marker
				return p, nil
			},
			Missing: Params{"n": "0", Tail: "nobody/0"},
			Read:    "GET /spaces/{space}/docs/{n}",
		}},
	}
}

// docs adds JSON routes with two placeholders.
func (a *tiny) withDocs(checkOwner bool) *tiny {
	find := func(w http.ResponseWriter, r *http.Request) (string, bool) {
		key := r.PathValue("space") + "/" + r.PathValue("n")
		_, ok := a.docs[key]
		if !ok || (checkOwner && who(r) != r.PathValue("space")) {
			http.NotFound(w, r)
			return "", false
		}
		return key, true
	}
	a.HandleFunc("GET /spaces/{space}/docs/{n}", a.in(func(w http.ResponseWriter, r *http.Request) {
		if key, ok := find(w, r); ok {
			_, _ = io.WriteString(w, a.docs[key])
		}
	}))
	a.HandleFunc("PUT /spaces/{space}/docs/{n}", a.in(func(w http.ResponseWriter, r *http.Request) {
		key, ok := find(w, r)
		if !ok {
			return
		}
		var in struct{ Text string }
		if r.Header.Get("Content-Type") != "application/json" || json.NewDecoder(r.Body).Decode(&in) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		a.docs[key] = in.Text
	}))
	return a
}

func docsSpec(a *tiny) Spec {
	s := a.spec()
	s.Rules["GET /spaces/{space}/docs/{n}"] = access.Owner("doc")
	s.Rules["PUT /spaces/{space}/docs/{n}"] = access.Owner("doc")
	s.Requests["PUT /spaces/{space}/docs/{n}"] = Request{Body: JSON(map[string]string{"text": Marker})}
	return s
}

func wantGreen(t *testing.T, s Spec) {
	t.Helper()
	if r := check(s); !r.green() {
		t.Errorf("want green, got:\n%s", r)
	}
}

// wantOnly expects exactly one finding.
func wantOnly(t *testing.T, s Spec, v verdict, text string) {
	t.Helper()
	r := check(s)
	if len(r.findings) != 1 || r.findings[0].verdict != v || !strings.Contains(r.String(), text) {
		t.Errorf("want one %s with %q, got:\n%s", v, text, r)
	}
}

func TestSeveralPlaceholdersAndJSON(t *testing.T) {
	wantGreen(t, docsSpec(newTiny().withDocs(true)))
	r := check(docsSpec(newTiny().withDocs(false)))
	if len(r.brokenBy()) != 2 || r.count(inconclusive) != 0 {
		t.Errorf("want both routes broken, got:\n%s", r)
	}
}

func TestParamBinding(t *testing.T) {
	for _, bad := range []bool{false, true} {
		a := newTiny().withDocs(true)
		a.HandleFunc("GET /audit/{owner}/{doc}", a.in(func(w http.ResponseWriter, r *http.Request) {
			if !bad && who(r) != "root" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			text, ok := a.docs[r.PathValue("owner")+"/"+r.PathValue("doc")]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = io.WriteString(w, text)
		}))
		s := docsSpec(a)
		const name = "GET /audit/{owner}/{doc}"
		s.Rules[name] = access.Roles("admin").On("doc").Param("owner", "doc", "space").Param("doc", "doc", "n")
		if bad {
			wantOnly(t, s, broken, name)
			continue
		}
		wantGreen(t, s)
		s.Rules[name] = access.Roles("admin").On("doc")
		wantOnly(t, s, inconclusive, "nothing fills {owner}")
	}
}

func TestSubtree(t *testing.T) {
	for _, bad := range []bool{false, true} {
		a := newTiny()
		a.HandleFunc("GET /files/", a.in(func(w http.ResponseWriter, r *http.Request) {
			key := strings.TrimPrefix(r.URL.Path, "/files/")
			text, ok := a.docs[key]
			if !ok || (!bad && !strings.HasPrefix(key, who(r)+"/")) {
				http.NotFound(w, r)
				return
			}
			_, _ = io.WriteString(w, text)
		}))
		s := a.spec()
		o := s.Objects["doc"]
		o.Read = "GET /files/"
		s.Objects["doc"] = o
		s.Rules["GET /files/"] = access.Owner("doc")
		if bad {
			wantOnly(t, s, broken, "GET /files/")
			continue
		}
		wantGreen(t, s)
		s.Rules["GET /files/"] = access.SignedIn
		wantOnly(t, s, inconclusive, "no path below the prefix is given")
	}
}

func TestPatternWithoutMethod(t *testing.T) {
	build := func(checksMethod bool) Spec {
		a := newTiny()
		a.HandleFunc("/export", a.in(func(w http.ResponseWriter, r *http.Request) {
			if checksMethod && r.Method != "GET" {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			_, _ = io.WriteString(w, "data")
		}))
		return a.spec()
	}
	wantOnly(t, build(true), broken, "// \"/export\" serves every method: write one entry for each, such as \"GET /export\"")

	s := build(true)
	s.Rules["GET /export"] = access.SignedIn
	wantGreen(t, s)

	s = build(false)
	s.Rules["GET /export"] = access.SignedIn
	r := check(s)
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		if !strings.Contains(r.String(), "BROKEN  GHX-RULE-02  "+m+" /export: no rule says who may use this method") {
			t.Errorf("%s was not reported:\n%s", m, r)
		}
	}
	if len(r.brokenBy()) != 0 {
		t.Error("a gap in the rules must not count as a successful attack")
	}

	s = build(true)
	s.Rules["/export"] = access.SignedIn
	if r := check(s); !strings.Contains(r.String(), "the rule names no method") {
		t.Errorf("got:\n%s", r)
	}
}

// A page without a marker: only Shows can tell success from a friendly refusal.
func TestShows(t *testing.T) {
	build := func(open bool, shows string) Spec {
		a := newTiny()
		a.HandleFunc("GET /admin", a.in(func(w http.ResponseWriter, r *http.Request) {
			if !open && who(r) != "root" {
				_, _ = io.WriteString(w, "sorry, "+who(r))
				return
			}
			_, _ = io.WriteString(w, "Settings")
		}))
		s := a.spec()
		s.Rules["GET /admin"] = access.Roles("admin")
		s.Requests["GET /admin"] = Request{Shows: shows}
		s.Refusals = func(actor string) []Refusal { return []Refusal{{Body: "sorry, " + actor}} }
		return s
	}
	wantGreen(t, build(false, "Settings"))
	wantGreen(t, build(false, ""))
	undeclared := build(false, "Settings")
	undeclared.Refusals = nil
	wantOnly(t, undeclared, inconclusive, "cannot tell success from refusal")
	wantOnly(t, build(true, "Settings"), broken, "the text in Shows")
	wantOnly(t, build(true, ""), inconclusive, "cannot tell success from refusal")
	wantOnly(t, build(false, "Other"), inconclusive, "lacks the text in Shows")
}

// Everybody, the administrator too, gets the login page with status 200.
// The error page of a broken session store must not pass for a login page.
func TestLoginCheckFailsForAnonymous(t *testing.T) {
	a := newTiny()
	s := a.spec()
	s.Target = Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if who(r) == "" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		a.ServeHTTP(w, r)
	}))
	wantOnly(t, s, inconclusive, "answered an anonymous visitor with a server error")
}

func TestStatusOnlyIsListed(t *testing.T) {
	r := check(docsSpec(newTiny().withDocs(true)))
	if want := "Held by a 4xx alone, no proof text to look for (see Request.Shows):\n  GET /me\n"; !strings.Contains(r.String(), want) {
		t.Errorf("missing %q in:\n%s", want, r)
	}
}

// The refusal page has a new token each time, so both samples are needed.
func TestRefusalPageWithToken(t *testing.T) {
	page := func(text string) string { return text + " csrf=" + newMarker() }
	for _, actual := range []string{"no access", "no access, but the card is 4111"} {
		s := oneRoute("GET /admin", access.Roles("admin"), rootOnly(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, page(actual))
		}))
		s.Refusals = func(string) []Refusal { return []Refusal{{Body: page("no access")}} }
		if actual == "no access" {
			wantGreen(t, s)
		} else {
			wantOnly(t, s, inconclusive, "cannot tell success from refusal")
		}
	}
}

func TestAllowedActorGetsTheLoginPage(t *testing.T) {
	a := newTiny()
	const page = "please sign in"
	a.HandleFunc("GET /admin", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, page) })
	s := a.spec()
	s.Target = Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/me" && who(r) == "" {
			_, _ = io.WriteString(w, page)
			return
		}
		a.ServeHTTP(w, r)
	}))
	s.Rules["GET /admin"] = access.Roles("admin")
	wantOnly(t, s, inconclusive, "got the answer of a refusal")
}

// The owner's own page does not show the marker.
func TestOwnerPageWithoutMarker(t *testing.T) {
	build := func(open bool, shows string) Spec {
		a := newTiny().withDocs(true)
		a.HandleFunc("GET /spaces/{space}/docs/{n}/size", a.in(func(w http.ResponseWriter, r *http.Request) {
			text, ok := a.docs[r.PathValue("space")+"/"+r.PathValue("n")]
			if !ok || (!open && who(r) != r.PathValue("space")) {
				http.NotFound(w, r)
				return
			}
			_, _ = fmt.Fprintf(w, "size: %d", len(text))
		}))
		s := docsSpec(a)
		s.Rules["GET /spaces/{space}/docs/{n}/size"] = access.Owner("doc")
		s.Requests["GET /spaces/{space}/docs/{n}/size"] = Request{Shows: shows}
		return s
	}
	wantGreen(t, build(false, "size:"))
	wantOnly(t, build(true, "size:"), broken, "the text in Shows")
	wantOnly(t, build(false, ""), inconclusive, "does not show the marker")
}

func TestServerErrorIsNotARefusal(t *testing.T) {
	a := newTiny()
	a.HandleFunc("GET /admin", func(w http.ResponseWriter, r *http.Request) {
		if who(r) != "root" {
			panic("secret-value")
		}
	})
	s := a.spec()
	s.Rules["GET /admin"] = access.Roles("admin")
	wantOnly(t, s, inconclusive, "the attack ended in an error")
	if strings.Contains(check(s).String(), "secret-value") {
		t.Error("the text of a panic was printed")
	}
}

func TestIncompleteSpecs(t *testing.T) {
	tests := map[string]struct {
		change func(*Spec)
		want   string
	}{
		"rule without route":    {func(s *Spec) { s.Rules["GET /old"] = access.Public }, "the rule has no route"},
		"request without route": {func(s *Spec) { s.Requests["GET /old"] = Request{} }, "the entry in Requests was not used"},
		"unknown grant":         {func(s *Spec) { s.Rules["GET /me"] = access.Rule{Grants: []access.Grant{{Who: "member"}}} }, "unknown grant"},
		"role nobody has":       {func(s *Spec) { s.Rules["GET /me"] = access.Roles("auditor") }, "nobody has the role auditor"},
		"unknown object":        {func(s *Spec) { s.Rules["GET /me"] = access.SignedIn.On("car") }, "unknown object"},
		"two kinds":             {func(s *Spec) { s.Rules["GET /me"] = access.AnyOf(access.Owner("doc"), access.Owner("car")) }, "ambiguous"},
		"no missing object": {func(s *Spec) {
			o := s.Objects["doc"]
			o.Missing = nil
			s.Objects["doc"] = o
			s.Rules["GET /me"] = access.Owner("doc")
		}, "no Missing"},
		"same Sees twice": {func(s *Spec) { s.Actors[1].Sees = s.Actors[0].Sees }, "has no unique Sees"},
		"marker in Shows": {func(s *Spec) { s.Requests["GET /me"] = Request{Shows: "saved " + Marker} }, "Shows cannot contain the marker"},
		"no second owner": {func(s *Spec) {
			o := s.Objects["doc"]
			o.Owners = []string{"anna"}
			s.Objects["doc"] = o
			s.Rules["GET /me"] = access.Owner("doc")
		}, "there is no second owner"},
		"no target":       {func(s *Spec) { s.Target = Target{} }, "no Target"},
		"no routes":       {func(s *Spec) { s.Routes = nil }, "no Routes"},
		"invalid route":   {func(s *Spec) { s.Routes = append(s.Routes, "GET account") }, "Routes has an invalid pattern"},
		"bad login check": {func(s *Spec) { s.LoginCheck = "/me" }, "no usable LoginCheck"},
		"useless login check": {func(s *Spec) {
			s.Actors[0].Sees = "401"
			s.Target = Handler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "401") }))
		}, "an anonymous visitor sees the same text"},
		"invalid JSON": {func(s *Spec) { s.Requests["GET /me"] = Request{Body: JSON(func() {})} }, "the request body cannot be built"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			s := newTiny().spec()
			wantGreen(t, s)
			tt.change(&s)
			wantOnly(t, s, inconclusive, tt.want)
		})
	}
}

// Pages for foreign and missing objects may differ in a random token only.
func TestMissingComparisonIgnoresTokens(t *testing.T) {
	for _, leak := range []bool{false, true} {
		a := newTiny().withDocs(true)
		s := docsSpec(a)
		s.Target = Handler(a.with404(leak))
		if !leak {
			wantGreen(t, s)
			continue
		}
		if r := check(s); r.count(broken) != 2 || !strings.Contains(r.String(), "CWE-204") {
			t.Errorf("the leak was not found:\n%s", r)
		}
	}
}

// with404 puts a new token on every 404 page and, with leak, says whether
// the document exists.
func (a *tiny) with404(leak bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(r.URL.Path, "/")
		if len(parts) == 5 && who(r) != "" && who(r) != parts[2] || strings.HasSuffix(r.URL.Path, "/0") && who(r) != "" {
			w.WriteHeader(http.StatusNotFound)
			_, _ = fmt.Fprintf(w, "not found, token %s", newMarker())
			if _, ok := a.docs[parts[2]+"/"+parts[4]]; ok && leak {
				_, _ = io.WriteString(w, " (not yours)")
			}
			return
		}
		a.ServeHTTP(w, r)
	})
}

// oneRoute is an application with GET /me and one more route.
func oneRoute(pattern string, rule access.Rule, h http.HandlerFunc) Spec {
	a := newTiny()
	a.HandleFunc(pattern, h)
	s := a.spec()
	s.Rules[pattern] = rule
	return s
}

func rootOnly(refuse http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if who(r) != "root" {
			refuse(w, r)
			return
		}
		_, _ = io.WriteString(w, "Settings")
	}
}

// Only the visitor without a login gets in.
func TestAnonymousIsAttacked(t *testing.T) {
	s := oneRoute("GET /admin", access.Roles("admin"), func(w http.ResponseWriter, r *http.Request) {
		if u := who(r); u != "root" && u != "" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = io.WriteString(w, "Settings")
	})
	s.Requests["GET /admin"] = Request{Shows: "Settings"}
	wantOnly(t, s, broken, "actors:   anonymous\n")
}

func TestStatusesThatSayNothing(t *testing.T) {
	for _, status := range []int{408, 425, 429, 500, 503} {
		s := oneRoute("GET /admin", access.Roles("admin"), rootOnly(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
		wantOnly(t, s, inconclusive, "the attack ended in an error")
	}
}

func TestRedirects(t *testing.T) {
	build := func(to, body string) Spec {
		a := newTiny()
		a.HandleFunc("GET /admin", rootOnly(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", to)
			w.WriteHeader(http.StatusFound)
			_, _ = io.WriteString(w, body)
		}))
		s := a.spec()
		s.Rules["GET /admin"] = access.Roles("admin")
		s.Target = Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/me" && who(r) == "" {
				http.Redirect(w, r, "/login?next=/me", http.StatusSeeOther)
				return
			}
			a.ServeHTTP(w, r)
		}))
		return s
	}
	wantGreen(t, build("/login?next=/admin", ""))
	if r := check(build("/login?next=/admin", "")); len(r.statusOnly) != 0 {
		t.Errorf("only a 4xx may be held by the status alone:\n%s", r)
	}
	wantOnly(t, build("/reports/7", ""), inconclusive, "cannot tell success from refusal")
	// The handler forgot to return after the redirect.
	wantOnly(t, build("/login?next=/admin", "card 4111"), inconclusive, "cannot tell success from refusal")

	for _, to := range []string{"/login", "/login?next=/", "/login?return_to=%2Fadmin", "/login?next=http%3A%2F%2Flocalhost%2Fadmin"} {
		wantGreen(t, build(to, ""))
	}
	for _, to := range []string{
		"/login?next=/admin&owner=ben@corp.test", "/login?next=/admin%3Fowner=ben", "/login?ben@corp.test",
		"/login?next=/users/ben", "/login#ben", "//ben.test/login", "/login?next=//ben.test/admin",
	} {
		wantOnly(t, build(to, ""), inconclusive, "cannot tell success from refusal")
	}

	s := build("/home", "")
	s.Refusals = func(string) []Refusal { return []Refusal{{Status: 302, Location: "/home"}} }
	wantGreen(t, s)
}

// The answer for a missing object has a random number of words.
func TestChangingMissingAnswer(t *testing.T) {
	a := newTiny().withDocs(true)
	n := 0
	s := docsSpec(a)
	delete(s.Rules, "PUT /spaces/{space}/docs/{n}")
	delete(s.Requests, "PUT /spaces/{space}/docs/{n}")
	s.Routes = s.Routes[:2]
	s.Target = Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/0") && who(r) != "" {
			n++
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, strings.Repeat("sorry, ", n))
			return
		}
		a.ServeHTTP(w, r)
	}))
	wantOnly(t, s, inconclusive, "different each time")
}

// The write only adds to the object, so its old marker stays.
func TestAppendingWriteIsNoticed(t *testing.T) {
	a := newTiny().withDocs(true)
	const name = "POST /spaces/{space}/docs/{n}/lines"
	a.HandleFunc(name, a.in(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		key := r.PathValue("space") + "/" + r.PathValue("n")
		if _, ok := a.docs[key]; ok {
			a.docs[key] += "\n" + string(b)
		}
		http.NotFound(w, r)
	}))
	s := docsSpec(a)
	s.Rules[name] = access.Owner("doc")
	s.Requests[name] = Request{Body: Body{ContentType: "text/plain", Data: Marker}}
	// The owner gets a 404 too, which is a finding of its own.
	if r := check(s); len(r.brokenBy()) != 1 || r.brokenBy()[0] != name {
		t.Errorf("the appended line was not noticed:\n%s", r)
	}
}

func TestRedirectOnPatternWithoutMethod(t *testing.T) {
	s := oneRoute("/export", access.SignedIn, newTiny().in(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			http.Redirect(w, r, "/done", http.StatusSeeOther)
		}
	}))
	delete(s.Rules, "/export")
	s.Rules["GET /export"] = access.SignedIn
	if r := check(s); r.count(broken) != 4 || !strings.Contains(r.String(), "BROKEN  GHX-RULE-02  POST /export: no rule says who may use this method") {
		t.Errorf("got:\n%s", r)
	}
}

func TestReadThatHidesTheMarker(t *testing.T) {
	s := docsSpec(newTiny().withDocs(true))
	o := s.Objects["doc"]
	o.Read = "GET /me"
	s.Objects["doc"] = o
	if r := check(s); r.count(broken) != 0 || !strings.Contains(r.String(), "Read does not show the marker of a fresh doc") {
		t.Errorf("got:\n%s", r)
	}
}

// The address holds the marker, and the error page repeats the address.
func TestMarkerInAddress(t *testing.T) {
	a := newTiny()
	a.HandleFunc("GET /pages/{slug}", a.in(func(w http.ResponseWriter, r *http.Request) {
		owner, ok := a.docs[r.PathValue("slug")]
		if !ok || owner != who(r) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = fmt.Fprintf(w, "no page %s", r.PathValue("slug"))
			return
		}
		_, _ = fmt.Fprintf(w, "title %s", strings.TrimPrefix(r.PathValue("slug"), "p-"))
	}))
	s := a.spec()
	s.Rules["GET /pages/{slug}"] = access.Owner("page")
	s.Objects["page"] = Object{Missing: Params{"slug": "p-none"}, Read: "GET /pages/{slug}",
		New: func(owner, marker string) (Params, error) {
			a.docs["p-"+marker] = owner
			return Params{"slug": "p-" + marker}, nil
		}}
	wantGreen(t, s)
}

func TestZeroChecksAreNotGreen(t *testing.T) {
	if (&report{}).green() {
		t.Error("a run without a single check is green")
	}
}

func TestCompare(t *testing.T) {
	g := func(lines ...string) [][]string {
		var out [][]string
		for _, l := range lines {
			out = append(out, pieces(l, outcome{}))
		}
		return out
	}
	tests := []struct {
		name string
		a, b [][]string
		want comparison
	}{
		{"equal", g("not found", "not found"), g("not found", "not found"), alike},
		{"long words", g("insufficient_permissions", "insufficient_permissions"), g("resource_not_found", "resource_not_found"), different},
		{"paths", g("see /errors/forbidden", "see /errors/forbidden"), g("see /errors/not-found", "see /errors/not-found"), different},
		{"tokens", g("t=a+/b", "t=c"), g("t=d", "t=e"), alike},
		{"escaped tokens", g("a&#43;b", "c"), g("d", "e%2Bf"), alike},
		{"token and code", g("x1 no", "x2 no"), g("x3 none", "x4 none"), different},
		{"name before a token", g("csrf=x1", "csrf=x2"), g("code=x3", "code=x4"), different},
		{"reason before a token", g("no-a1x", "no-b2x"), g("yes-c3x", "yes-d4x"), different},
		{"reason after a token", g("a1-no", "b2-no"), g("c3-yes", "d4-yes"), different},
		{"counter by tens", g("r-101", "r-111"), g("r-102", "r-112"), alike},
		{"counter with unit", g("101.ms", "111.ms"), g("102.ms", "112.ms"), alike},
		{"clock", g("10.17", "10.31"), g("10.19", "10.28"), alike},
		{"digits after a separator", g("11.05", "21.05"), g("12.06", "22.06"), alike},
		{"chance prefix", g("x7a", "x7b"), g("xc", "xd"), alike},
		{"one side changes", g("a", "b"), g("c", "c"), unclear},
		{"more words", g("no", "no"), g("no such", "no such"), different},
		{"unstable length", g("no", "no"), g("no such", "no"), unclear},
	}
	for _, tt := range tests {
		if got := compare(tt.a, tt.b); got != tt.want {
			t.Errorf("%s: got %d, want %d", tt.name, got, tt.want)
		}
	}
}

// loginPage answers visitors without a login with status 200 on every route.
func loginPage(a *tiny, page func(*http.Request) string) Target {
	return Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if who(r) == "" {
			_, _ = io.WriteString(w, page(r))
			return
		}
		a.ServeHTTP(w, r)
	}))
}

func TestLoginPageDetails(t *testing.T) {
	n := 0
	pages := map[string]func(*http.Request) string{
		"address of the page": func(r *http.Request) string { return `<input name="next" value="` + r.URL.Path + `">` },
		"new token":           func(*http.Request) string { return "csrf=" + newMarker() },
		// The clock stands still for the first samples.
		"clock": func(*http.Request) string { n++; return fmt.Sprintf("time %d", max(n, 3)/3) },
	}
	for name, page := range pages {
		t.Run(name, func(t *testing.T) {
			a := newTiny()
			a.HandleFunc("GET /admin", rootOnly(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }))
			s := a.spec()
			s.Rules["GET /admin"] = access.Roles("admin")
			s.Target = loginPage(a, page)
			wantGreen(t, s)
		})
	}
}

// The owner gets the old text back, and nothing was written.
func TestEchoDoesNotProveAWrite(t *testing.T) {
	a := newTiny().withDocs(true)
	const name = "POST /spaces/{space}/docs/{n}"
	a.HandleFunc(name, a.in(func(w http.ResponseWriter, r *http.Request) {
		text, ok := a.docs[r.PathValue("space")+"/"+r.PathValue("n")]
		if !ok || who(r) != r.PathValue("space") {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, text)
	}))
	s := docsSpec(a)
	s.Rules[name] = access.Owner("doc")
	s.Requests[name] = Request{Body: Form(map[string][]string{"text": {Marker}})}
	wantOnly(t, s, inconclusive, "cannot be read back")
}

func TestRefusalsDoNotCountWhenNobodyGetsIn(t *testing.T) {
	build := func(extra bool) *report {
		a := newTiny()
		s := a.spec()
		if extra {
			a.HandleFunc("GET /admin", a.in(http.NotFound))
			s.Routes = a.Routes()
			s.Rules["GET /admin"] = access.Roles("admin")
		}
		return check(s)
	}
	without, with := build(false), build(true)
	if with.count(inconclusive) != 1 || with.held != without.held {
		t.Errorf("refusals were counted:\n%s", with)
	}
}

// Two rounds differ by chance; the next two show that it was chance.
func TestChanceIsNotALeak(t *testing.T) {
	a := newTiny().withDocs(true)
	const name = "GET /spaces/{space}/docs/{n}"
	refusals := map[string]int{}
	s := docsSpec(a)
	delete(s.Rules, "PUT /spaces/{space}/docs/{n}")
	delete(s.Requests, "PUT /spaces/{space}/docs/{n}")
	s.Routes = s.Routes[:2]
	s.Target = Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(r.URL.Path, "/")
		if len(parts) != 5 || who(r) == "" || who(r) == parts[2] && parts[4] != "0" {
			a.ServeHTTP(w, r)
			return
		}
		i := refusals[who(r)]
		refusals[who(r)]++
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, []string{"red", "blue", "blue", "red", "blue", "red", "red", "blue"}[i%8])
	}))
	if r := check(s); !r.green() {
		t.Errorf("%s: want green, got:\n%s", name, r)
	}
}

// skip leaves a check out, and unskip takes that back. Neither changes another Spec with the same list.
func (s *Spec) skip(check, reason string) {
	s.unskip(check)
	s.NotChecked = append(s.NotChecked, NotChecked{check, reason})
}

func (s *Spec) unskip(check string) {
	s.NotChecked = slices.DeleteFunc(slices.Clone(s.NotChecked), func(c NotChecked) bool { return c.Check == check })
}

// withPublish adds a route that sets a flag next to the text, and replaces the
// Read route by one that shows both and whatever extra returns.
func withPublish(late bool, extra func() string) (*tiny, Spec) {
	a := newTiny().withDocs(true)
	public := map[string]bool{}
	const publish, read = "POST /spaces/{space}/docs/{n}/publish", "GET /spaces/{space}/docs/{n}/status"
	a.HandleFunc(publish, a.in(func(w http.ResponseWriter, r *http.Request) {
		key := r.PathValue("space") + "/" + r.PathValue("n")
		_, ok := a.docs[key]
		mine := who(r) == r.PathValue("space")
		if ok && (mine || late) {
			public[key] = true
		}
		if !ok || !mine {
			http.NotFound(w, r)
		}
	}))
	a.HandleFunc(read, a.in(func(w http.ResponseWriter, r *http.Request) {
		key := r.PathValue("space") + "/" + r.PathValue("n")
		if text, ok := a.docs[key]; ok && who(r) == r.PathValue("space") {
			_, _ = fmt.Fprintf(w, "%s %s", text, extra())
			if public[key] {
				_, _ = io.WriteString(w, " published")
			}
			return
		}
		http.NotFound(w, r)
	}))
	s := docsSpec(a)
	s.Rules[publish], s.Rules[read] = access.Owner("doc"), access.Owner("doc")
	o := s.Objects["doc"]
	o.Read = read
	s.Objects["doc"] = o
	return a, s
}

// ticking returns a clock that moves on with every look, and soon gets to another second. It does not show the
// real time: when a minute begins, two numbers change at once, and that can make a result INCONCLUSIVE.
func ticking() func() time.Time {
	now := time.Date(2026, 12, 31, 14, 27, 51, 998_000_000, time.UTC)
	return func() time.Time {
		now = now.Add(137_003 * time.Nanosecond)
		return now
	}
}

// The Read page changes by itself. That is no attack, and it hides none.
func TestObjectComparedBeforeAndAfter(t *testing.T) {
	defer func(d time.Duration) { lookPause = d }(lookPause)
	lookPause = 0
	n, now := 0, ticking()
	extras := map[string]func() string{
		"nothing": func() string { return "" },
		"token":   newMarker,
		"counter": func() string { n++; return fmt.Sprint(n) },
		"clock":   func() string { return now().Format(time.RFC3339Nano) },
		"second":  func() string { n++; return fmt.Sprint(n / 37) }, // seldom moves on
	}
	for phase := range 4 { // moves on in every other pair of looks
		k := phase
		extras[fmt.Sprint("every fourth look ", phase)] = func() string { k++; return fmt.Sprint(k / 4) }
	}
	for name, extra := range extras {
		t.Run(name, func(t *testing.T) {
			_, s := withPublish(false, extra)
			wantGreen(t, s)
			_, s = withPublish(true, extra)
			wantOnly(t, s, broken, "POST /spaces/{space}/docs/{n}/publish: somebody gets at")
		})
	}
}

// A clock that moves on in steps often shows the same time twice, and then not. That can make
// a result INCONCLUSIVE, but it is no attack, and it hides none. The time comes from the test.
func TestClockInSteps(t *testing.T) {
	defer func(d time.Duration) { lookPause = d }(lookPause)
	lookPause = 0
	const publish = "POST /spaces/{space}/docs/{n}/publish"
	for _, step := range []time.Duration{100 * time.Microsecond, 500 * time.Microsecond, 2 * time.Millisecond, 15600 * time.Microsecond} {
		for i := range 4 {
			seed(i)
			now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
			clock := func() string { // a look takes up to 0.4 milliseconds
				now = now.Add(time.Duration(chance.IntN(400)) * time.Microsecond)
				return now.Truncate(step).Format(time.RFC3339Nano)
			}
			_, s := withPublish(false, clock)
			if r := check(s); r.count(broken) != 0 {
				t.Errorf("step %v, run %d: false alarm:\n%s", step, i, r)
			}
			_, s = withPublish(true, clock)
			if r := check(s); !slices.Equal(r.brokenBy(), []string{publish}) {
				t.Errorf("step %v, run %d: want only %s, got:\n%s", step, i, publish, r)
			}
		}
	}
}

// The page changes in the first look at an attack, in two attacked rounds and
// in no idle one. The next two rounds show that this was chance.
func TestTwoRoundsAreNotEnough(t *testing.T) {
	looks, value := 0, 0
	pattern := []int{1, 1, 0, 0, 1, 0, 1, 1, 0} // first, then attacked, idle, idle, attacked, ...
	_, s := withPublish(false, func() string {
		if looks%2 == 1 {
			value += pattern[looks/2%len(pattern)]
		}
		looks++
		return fmt.Sprint(value)
	})
	// Only the refused attempts look at the object.
	delete(s.Rules, "PUT /spaces/{space}/docs/{n}")
	delete(s.Requests, "PUT /spaces/{space}/docs/{n}")
	for i, r := range s.Routes {
		if strings.HasPrefix(r, "PUT ") {
			s.Routes = append(s.Routes[:i:i], s.Routes[i+1:]...)
			break
		}
	}
	wantGreen(t, s)
}

// Each account can leave one comment, and it is taken before the refusal.
func TestOneCommentPerAccount(t *testing.T) {
	a := newTiny().withDocs(true)
	const comment, read = "POST /spaces/{space}/docs/{n}/comments", "GET /spaces/{space}/docs/{n}/page"
	comments := map[string]string{} // by author
	a.HandleFunc(comment, a.in(func(w http.ResponseWriter, r *http.Request) {
		if _, done := comments[who(r)]; !done {
			b, _ := io.ReadAll(r.Body)
			comments[who(r)] = string(b)
		}
		if who(r) != r.PathValue("space") || r.PathValue("n") == "0" {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, "thank you")
	}))
	a.HandleFunc(read, a.in(func(w http.ResponseWriter, r *http.Request) {
		text, ok := a.docs[r.PathValue("space")+"/"+r.PathValue("n")]
		if !ok || who(r) != r.PathValue("space") {
			http.NotFound(w, r)
			return
		}
		_, _ = fmt.Fprintf(w, "%s\n%s", text, comments["root"])
	}))
	s := docsSpec(a)
	s.Rules[comment], s.Rules[read] = access.Owner("doc"), access.Owner("doc")
	s.Requests[comment] = Request{Body: Body{ContentType: "text/plain", Data: Marker}, Shows: "thank you"}
	o := s.Objects["doc"]
	o.Read = read
	o.Owners = []string{"anna", "ben"}
	s.Objects["doc"] = o
	r := check(s)
	if by := r.brokenBy(); len(by) != 1 || by[0] != comment || r.count(inconclusive) != 0 {
		t.Errorf("the comment of root was not noticed:\n%s", r)
	}
}

// withSessions replaces the name in the header by a session. With single, a
// login ends the older ones of the same user.
func withSessions(s Spec, single bool) (Spec, map[string]string) {
	sessions, n := map[string]string{}, 0
	for i, actor := range s.Actors {
		s.Actors[i].Login = func() (Auth, error) {
			if single {
				maps.DeleteFunc(sessions, func(_, name string) bool { return name == actor.Name })
			}
			n++
			id := fmt.Sprintf("session%d", n)
			sessions[id] = actor.Name
			return func(r *http.Request) error { r.Header.Set("X-Session", id); return nil }, nil
		}
	}
	inner := s.Target
	s.Target = Target{do: func(r *http.Request) exchange {
		if name := sessions[r.Header.Get("X-Session")]; name != "" {
			r.Header.Set("X-User", name)
		}
		return inner.do(r)
	}}
	return s, sessions
}

func TestOneSessionPerUser(t *testing.T) {
	s, _ := withSessions(docsSpec(newTiny().withDocs(true)), true)
	wantGreen(t, s)
	s, _ = withSessions(docsSpec(newTiny().withDocs(false)), true)
	if r := check(s); len(r.brokenBy()) != 2 {
		t.Errorf("want both routes broken, got:\n%s", r)
	}
}

// The refused write signs the owner out. The page has a token of the session,
// so it differs after a new login, although the object is the same.
func TestAttackEndsTheLoginOfTheReader(t *testing.T) {
	const put = "PUT /spaces/{space}/docs/{n}"
	s, sessions := withSessions(docsSpec(newTiny().withDocs(true)), false)
	inner := s.Target
	s.Target = Target{do: func(r *http.Request) exchange {
		parts := strings.Split(r.URL.Path, "/")
		if r.Method == "PUT" && sessions[r.Header.Get("X-Session")] != parts[2] {
			maps.DeleteFunc(sessions, func(_, name string) bool { return name == parts[2] })
		}
		out := inner.do(r)
		if r.Method == "GET" && len(parts) == 5 && out.status == http.StatusOK {
			out.body += " csrf=" + r.Header.Get("X-Session")
		}
		return out
	}}
	r := check(s)
	if r.count(broken) != 0 || !strings.Contains(r.String(), put+": the login of the reader did not survive the attack") {
		t.Errorf("got:\n%s", r)
	}
}

// A clock with seconds moves on just during the first attack.
func TestSecondsMoveOnDuringAnAttack(t *testing.T) {
	var start time.Time
	looks := 0
	_, s := withPublish(false, func() string {
		looks++
		if looks == 2 {
			start = time.Now()
		}
		if looks < 2 {
			return "at 0"
		}
		return fmt.Sprintf("at %d", 1+int(time.Since(start).Seconds()))
	})
	begun := time.Now()
	wantGreen(t, s)
	if time.Since(begun) < time.Second {
		t.Error("the clock was not waited for, so the test shows nothing")
	}
}

// Read is a list of everything, so it grows with every new object.
func TestObjectInAGrowingList(t *testing.T) {
	defer func(d time.Duration) { lookPause = d }(lookPause)
	lookPause = 0
	for phase := range 40 {
		late, looks := phase%2 == 1, phase/2
		a := newTiny().withDocs(true)
		s := docsSpec(a)
		public := map[string]bool{}
		a.HandleFunc("GET /all", a.in(func(w http.ResponseWriter, r *http.Request) {
			if who(r) != "root" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			looks++ // a number that seldom moves on, in one phase just during an attack
			_, _ = fmt.Fprintf(w, "visits: %d0\n", looks/20)
			for i := range a.n + 1 {
				for _, o := range []string{"anna", "ben", "root"} {
					key := fmt.Sprintf("%s/%d", o, i)
					if text, ok := a.docs[key]; ok {
						_, _ = fmt.Fprintf(w, "%s public:%v\n", text, public[key])
					}
				}
			}
		}))
		a.HandleFunc("PUT /all/{space}/{n}", a.in(func(w http.ResponseWriter, r *http.Request) {
			if late || who(r) == "root" {
				public[r.PathValue("space")+"/"+r.PathValue("n")] = true
			}
			if who(r) != "root" {
				w.WriteHeader(http.StatusForbidden)
			}
		}))
		s.Routes = a.Routes()
		s.Rules["GET /all"] = access.Roles("admin").On("doc")
		s.Rules["PUT /all/{space}/{n}"] = access.Roles("admin").On("doc")
		o := s.Objects["doc"]
		o.Read, o.ReadAs = "GET /all", "root"
		s.Objects["doc"] = o
		r := check(s)
		if !late && !r.green() || late && !strings.Contains(r.String(), "BROKEN  GHX-ACCESS-02  PUT /all/{space}/{n}: ") {
			t.Errorf("phase %d, late=%v, got:\n%s", phase, late, r)
		}
	}
}

// An allowed write that Read does not show proves nothing about refused ones.
func TestUncheckedWritesAreListed(t *testing.T) {
	const publish = "POST /spaces/{space}/docs/{n}/publish"
	_, s := withPublish(false, func() string { return "" })
	if r := check(s); len(r.unchecked) != 0 {
		t.Errorf("every write shows in Read, got:\n%s", r)
	}
	_, s = withPublish(true, func() string { return "" })
	o := s.Objects["doc"]
	o.Read = "GET /spaces/{space}/docs/{n}" // without the flag
	s.Objects["doc"] = o
	s.Requests[publish] = Request{Shows: "X-Done"}
	inner := s.Target
	s.Target = Target{do: func(r *http.Request) exchange {
		out := inner.do(r)
		if strings.HasSuffix(r.URL.Path, "/publish") && out.status == http.StatusOK {
			out.body = "X-Done"
		}
		return out
	}}
	r := check(s)
	if !r.green() || !strings.Contains(r.String(), "Object.Read:\n  "+publish+"\n") {
		t.Errorf("the write is not listed:\n%s", r)
	}
}

// The database is away for a moment, just when the object is read back.
func TestReadBackErrorIsNotAChange(t *testing.T) {
	a := newTiny().withDocs(true)
	s := docsSpec(a)
	failNext := false
	s.Target = Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" && r.URL.Path != "/me" && failNext {
			failNext = false
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		failNext = failNext || r.Method == "PUT" && who(r) == "root" && !strings.HasSuffix(r.URL.Path, "/0")
		a.ServeHTTP(w, r)
	}))
	wantOnly(t, s, inconclusive, "the object could not be read back")
}

// The number of a document also occurs in the time of the error page.
func TestNumberInTheClock(t *testing.T) {
	for first := range 60 {
		numberInTheClock(t, first)
	}
}

func numberInTheClock(t *testing.T, first int) {
	t.Helper()
	a := newTiny().withDocs(true)
	a.n = first
	tick := 0
	s := docsSpec(a)
	s.Target = Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(r.URL.Path, "/")
		if len(parts) == 5 && who(r) != "" && (who(r) != parts[2] || parts[4] == "0") {
			tick++
			w.WriteHeader(http.StatusNotFound)
			_, _ = fmt.Fprintf(w, "not found at 15:%d:%d.%d", a.n/9, a.n, tick)
			return
		}
		a.ServeHTTP(w, r)
	}))
	wantGreen(t, s)
}

// Two servers answer in turn, and each prints its name.
func TestTwoServersInTurn(t *testing.T) {
	a := newTiny().withDocs(true)
	n := 0
	s := docsSpec(a)
	s.Target = Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(r.URL.Path, "/")
		if len(parts) == 5 && who(r) != "" && (who(r) != parts[2] || parts[4] == "0") {
			n++
			w.WriteHeader(http.StatusNotFound)
			_, _ = fmt.Fprintf(w, "not found, web-%d", n%2)
			return
		}
		a.ServeHTTP(w, r)
	}))
	wantGreen(t, s)
}

// The clock is found again although the list has grown in the meantime.
func TestExplains(t *testing.T) {
	look := func(before, after string) *watch {
		return &watch{marker: "MINE", before: exchange{body: before}, after: exchange{body: after}}
	}
	tests := []struct {
		name         string
		first, later *watch
		want         bool
	}{
		{"header, newest first", look("at 1; MINE; old", "at 2; MINE; old"), look("at 5; new; MINE; old", "at 6; new; MINE; old"), true},
		{"footer, newest last", look("old; MINE; at 1", "old; MINE; at 2"), look("old; MINE; new; at 5", "old; MINE; new; at 6"), true},
		{"in the middle", look("a; MINE 1; b", "a; MINE 2; b"), look("a; c; MINE 3; b; d", "a; c; MINE 4; b; d"), true},
		{"another place", look("at 1; MINE no", "at 1; MINE yes"), look("at 1; MINE no", "at 2; MINE no"), false},
		{"only one of two", look("at 1; MINE no", "at 2; MINE yes"), look("at 1; MINE no", "at 2; MINE no"), false},
		{"longer", look("MINE", "MINE and more"), look("MINE 1", "MINE 2"), false},
		{"both longer", look("MINE", "MINE and more"), look("MINE", "MINE and news"), true},
	}
	for _, tt := range tests {
		if got := explains([]*watch{tt.later}, tt.first); got != tt.want {
			t.Errorf("%s: got %v", tt.name, got)
		}
	}
}

func TestReplaceWord(t *testing.T) {
	if got := replaceWord("7 a7 /7/ 77 7", "7"); got != "_id_ a7 /_id_/ 77 _id_" {
		t.Errorf("got %q", got)
	}
}

func TestPatternFill(t *testing.T) {
	tests := []struct{ pattern, want string }{
		{"GET /a/{id}", "/a/x%2Fy"},
		{"GET /a/{id}/{rest...}", "/a/x%2Fy/p/q%3F"},
		{"GET /a/{$}", "/a/"},
		{"GET /a/", "/a/t/u"},
		{"example.com/a", "/a"},
	}
	for _, tt := range tests {
		p, err := parsePattern(tt.pattern)
		if err != nil {
			t.Fatal(err)
		}
		if got := p.fill(Params{"id": "x/y", "rest": "p/q?", Tail: "t/u"}); got != tt.want {
			t.Errorf("%s: got %s, want %s", tt.pattern, got, tt.want)
		}
	}
	if p, _ := parsePattern("GET /a/{$}"); len(p.placeholders()) != 0 {
		t.Error("{$} is not a placeholder")
	}
}

// brokenBy returns the routes where an attack succeeded that no exception tells
// of.
func (r *report) brokenBy() []string {
	var out []string
	for _, f := range r.findings {
		if f.verdict == broken && !f.coverage && !r.known(f) && !slices.Contains(out, f.route) {
			out = append(out, f.route)
		}
	}
	return out
}
