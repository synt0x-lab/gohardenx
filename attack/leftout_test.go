package attack

import (
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/route"
)

// withMore adds routes that no rule is about.
func withMore(patterns ...string) Spec {
	a := newTiny().withDocs(true)
	for _, p := range patterns {
		a.HandleFunc(p, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") })
	}
	return docsSpec(a)
}

func TestLeftOut(t *testing.T) {
	const reason = "public, and without data of users"
	leave := func(routes ...string) []LeftOut { return []LeftOut{{Routes: routes, Reason: reason}} }
	for name, tt := range map[string]struct {
		more []string
		out  []LeftOut
		rule string // one more
		want []string
	}{
		"nothing":           {nil, nil, "", nil},
		"not left out":      {[]string{"GET /healthz"}, nil, "", []string{"1 route has no rule that says who may use it"}},
		"left out":          {[]string{"GET /healthz"}, leave("GET /healthz"), "", nil},
		"other spaces":      {[]string{"GET /healthz"}, leave("GET  /healthz"), "", nil},
		"new route":         {[]string{"GET /healthz", "GET /new"}, leave("GET /healthz"), "", []string{"1 route has no rule that says who may use it"}},
		"no reason":         {[]string{"GET /healthz"}, []LeftOut{{Routes: []string{"GET /healthz"}, Reason: " \n"}}, "", []string{"the spec is incomplete: bad LeftOut number 1"}},
		"no routes":         {nil, []LeftOut{{Reason: reason}}, "", []string{"the spec is incomplete: bad LeftOut number 1"}},
		"unknown":           {nil, leave("GET /healthz"), "", []string{"LeftOut names a route that does not exist"}},
		"invalid":           {nil, leave("healthz"), "", []string{"LeftOut names a route that does not exist"}},
		"a prefix is exact": {[]string{"GET /files/a", "GET /files/"}, leave("GET /files/"), "", []string{"1 route has no rule that says who may use it"}},
		"no wildcard":       {[]string{"GET /files/a"}, leave("GET /files/{name}"), "", []string{"1 route has no rule that says who may use it", "LeftOut names a route that does not exist"}},
		"no such prefix": {[]string{"GET /admin/users"}, leave("GET /admin/"), "",
			[]string{"1 route has no rule that says who may use it", "LeftOut names a route that does not exist"}},
		"twice":      {[]string{"GET /healthz"}, append(leave("GET /healthz"), leave("GET /healthz")...), "", []string{"LeftOut names a route twice"}},
		"has a rule": {[]string{"GET /healthz"}, leave("GET /healthz"), "GET /healthz", []string{"LeftOut names a route that has a rule"}},
		"any method": {[]string{"/export"}, leave("/export"), "", nil},
		"one of its methods": {[]string{"/export"}, leave("GET /export"), "",
			[]string{"1 route has no rule that says who may use it", "LeftOut names a route that does not exist"}},
		"has a rule for a method": {[]string{"/export"}, leave("/export"), "GET /export",
			append(slices.Repeat([]string{attackByID(methodNoRule).Title}, 4), "LeftOut names a route that has a rule")},
		// The method has a route of its own, so the rule is about that one.
		"next to a method": {[]string{"/export", "GET /export"}, leave("/export"), "GET /export", nil},
	} {
		s := withMore(tt.more...)
		s.LeftOut = tt.out
		if tt.rule != "" {
			s.Rules[tt.rule] = access.Public
		}
		r := check(s)
		got := titlesOf(r)
		slices.Sort(tt.want)
		if !slices.Equal(got, tt.want) || len(tt.want) == 0 && !r.green() {
			t.Errorf("%s: want %q, got %q:\n%s", name, tt.want, got, r)
		}
	}
}

func TestLeftOutIsShown(t *testing.T) {
	s := withMore("GET /healthz", "/export", "GET /new")
	s.LeftOut = []LeftOut{{Routes: []string{"GET /healthz", "/export"}, Reason: "public,\nand without data"}, {Routes: []string{"GET /new"}, Reason: "ticket 12"}}
	r := check(s)
	text := r.String()
	first, _, _ := strings.Cut(text, "\n")
	if !r.green() || !strings.HasSuffix(first, "checks held, 3 of 6 routes left out") {
		t.Errorf("want green, and the number in the first line:\n%s", text)
	}
	if want := "\nLeft out, as LeftOut says. These attacks say nothing about them:\n  public, and without data\n    GET /healthz\n    /export\n  ticket 12\n    GET /new\n"; !strings.Contains(text, want) {
		t.Errorf("want %q in:\n%s", want, text)
	}
	if text := check(withMore()).String(); strings.Contains(strings.ToLower(text), "left out") {
		t.Errorf("nothing is left out:\n%s", text)
	}
}

func TestEverythingLeftOut(t *testing.T) {
	s := withMore()
	s.LeftOut = []LeftOut{{Routes: s.Routes, Reason: "later"}}
	s.Rules, s.Requests, s.Objects = access.Rules{}, nil, nil
	if r := wantTitles(t, "all", s, "every route is left out"); r.green() {
		t.Error("green")
	}
}

// A route that is left out can still be the one that shows an object, a login or a token.
// Its entry in Requests is then needed, and its answers are still looked at.
func TestLeftOutButOpened(t *testing.T) {
	read := func(more func(*Spec)) Spec {
		s := docsSpec(newTiny().withDocs(true))
		delete(s.Rules, getDoc)
		s.LeftOut = []LeftOut{{Routes: []string{getDoc}, Reason: "tested elsewhere"}}
		s.Requests[getDoc] = Request{Query: map[string]string{"full": "1"}}
		if more != nil {
			more(&s)
		}
		return s
	}
	wantTitles(t, "read", read(nil))
	wantTitles(t, "not opened", read(func(s *Spec) {
		o := s.Objects["doc"]
		o.Read = ""
		s.Objects["doc"] = o
		s.Requests["PUT /spaces/{space}/docs/{n}"] = Request{}
	}), "the entry in Requests was not used", "an allowed actor was turned away")
	unused := func(s Spec) string {
		for _, f := range check(s).findings {
			if f.title == "the entry in Requests was not used" {
				return f.evidence
			}
		}
		return ""
	}
	left := withMore("GET /healthz", "/export")
	left.LeftOut = []LeftOut{{Routes: []string{"GET /healthz", "/export"}, Reason: "public"}}
	for _, p := range []string{"GET /healthz", "/export", "GET /export"} {
		left.Requests = map[string]Request{"PUT /spaces/{space}/docs/{n}": docsSpec(newTiny()).Requests["PUT /spaces/{space}/docs/{n}"], p: {}}
		if got := unused(left); got != "LeftOut leaves this route out, and nothing else opens it; remove the entry" {
			t.Errorf("%s: %q", p, got)
		}
	}
	left.Requests["GET /gone"], left.LeftOut = Request{}, nil
	delete(left.Requests, "GET /export")
	if got := unused(left); got != "no route with a rule has this pattern" {
		t.Errorf("not left out: %q", got)
	}
	r := check(read(func(s *Spec) {
		s.unskip(NoStore)
	}))
	if !strings.Contains(r.String(), "GHX-CACHE-01") || !strings.Contains(r.String(), getDoc) {
		t.Errorf("the answers of the page must be looked at:\n%s", r)
	}
	s := withMore()
	delete(s.Rules, "GET /me")
	s.LeftOut = []LeftOut{{Routes: []string{"GET /me"}, Reason: "tested elsewhere"}}
	s.Requests["GET /me"] = Request{Header: map[string]string{"Accept": "text/html"}}
	wantTitles(t, "login", s)
}

const theFallback = "GET " + route.Fallback

// withFallback has a handler for what no route serves, which is not in the list of routes
// unless it is added by hand. more are further routes.
func withFallback(rule access.Rule, h http.HandlerFunc, more ...string) Spec {
	a := newTiny().withDocs(true)
	for _, p := range more {
		a.HandleFunc(p, a.in(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "a route") }))
	}
	s := docsSpec(a)
	s.Routes = append(s.Routes, route.Fallback)
	if !slices.Contains(more, "/") {
		a.HandleFunc("/", h)
	}
	s.Rules[theFallback] = rule
	for _, p := range more {
		if !strings.HasPrefix(p, "/") {
			s.Rules[p] = access.SignedIn
			q, _ := parsePattern(p)
			fill := Params{}
			for _, name := range q.placeholders() {
				fill[name] = "x"
			}
			s.Requests[p] = Request{Params: fill}
		}
	}
	return s
}

func frontPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.NotFound(w, r)
		return
	}
	_, _ = io.WriteString(w, "front page")
}

func TestFallback(t *testing.T) {
	const covered = "another route serves this address"
	shows := func(s Spec, tail string) Spec {
		q := Request{Shows: "front page"}
		if tail != "" {
			q.Params = Params{Tail: tail}
		}
		s.Requests[theFallback] = q
		return s
	}
	wantTitles(t, "front page", shows(withFallback(access.Public, frontPage), ""))
	wantTitles(t, "not found", withFallback(access.Nobody, http.NotFound))
	wantTitles(t, "nobody may", shows(withFallback(access.Nobody, frontPage), ""), attackByID(nobodyMay).Title)
	wantTitles(t, "signed in only", shows(withFallback(access.SignedIn, frontPage), ""), attackByID(visitorGetsIn).Title)
	r := wantTitles(t, "every method", shows(withFallback(access.Public, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "front page") }), ""),
		slices.Repeat([]string{attackByID(methodNoRule).Title}, 4)...)
	wantRepair(t, r)
	if !strings.Contains(r.String(), "what no other route serves accepts this method too") || !strings.Contains(r.String(), "POST "+route.Fallback) {
		t.Errorf("no advice:\n%s", r)
	}

	// Routes with any number of fixed placeholders do not fit the address.
	wantTitles(t, "placeholders", shows(withFallback(access.Public, frontPage, "GET /{a}", "GET /{a}/{b}", "GET /{a}/{b}/{c}/x/{$}"), ""))
	wantTitles(t, "prefixes", shows(withFallback(access.Public, frontPage, "GET /x/{rest...}", "GET /y/"), ""))
	// "/{a}/{rest...}" fits all but a short one.
	wantTitles(t, "short", shows(withFallback(access.Public, frontPage, "GET /{a}/{b}/{rest...}"), ""))
	// Nothing is left for the fallback.
	for _, p := range []string{"GET /{rest...}", "GET /", "/"} {
		s := shows(withFallback(access.Public, frontPage, p), "")
		if p == "/" {
			s.LeftOut = []LeftOut{{Routes: []string{p}, Reason: "not what this is about"}}
		}
		r := check(s)
		if !strings.Contains(r.String(), "INCONCLUSIVE  "+theFallback+": "+covered) || !strings.Contains(r.String(), p+" fits it") {
			t.Errorf("%s: want that it serves the address:\n%s", p, r)
		}
	}
	// An address of your own must not belong to a route either.
	wantTitles(t, "own address", shows(withFallback(access.Public, frontPage), "about/us"))
	for _, tail := range []string{"me", "ME", "me/", "x/../me", "/me", "spaces/a/docs/1"} {
		wantTitles(t, tail, shows(withFallback(access.Public, frontPage), tail), covered, covered, covered, covered, covered)
	}

	text := check(shows(withFallback(access.Public, frontPage), "")).String()
	if !strings.Contains(text, "What no other route serves. Only one address was tried:\n  "+theFallback+"\n") {
		t.Errorf("the report must say what was tried:\n%s", text)
	}

	s := withFallback(access.Public, frontPage)
	delete(s.Rules, theFallback)
	wantTitles(t, "no rule", s, "1 route has no rule that says who may use it")
	s.LeftOut = []LeftOut{{Routes: []string{route.Fallback}, Reason: "public"}}
	wantTitles(t, "left out", s)
	s = withFallback(access.Public, frontPage)
	delete(s.Rules, theFallback)
	s.Rules[route.Fallback] = access.Public
	wantTitles(t, "no method", s, "1 route has no rule that says who may use it", "the rule names no method")
}

// namesMethod reports whether a request is about a route with another method. No route has it
// with this one, so it ends at the fallback.
func namesMethod(r *http.Request) bool { return r.Header.Get("X-HTTP-Method-Override") != "" }

// Every method asks for an address that no route has, and not for "/".
func TestFallbackAddressOfEachMethod(t *testing.T) {
	asked := map[string][]string{}
	s := withFallback(access.Public, func(w http.ResponseWriter, r *http.Request) {
		if !namesMethod(r) {
			asked[r.Method] = append(asked[r.Method], r.URL.Path)
		}
		frontPage(w, r)
	})
	s.Requests[theFallback] = Request{Shows: "front page"}
	wantTitles(t, "all methods", s)
	s.Rules["POST "+route.Fallback] = access.Nobody
	wantTitles(t, "a rule for another method", s)
	for _, m := range commonMethods {
		if len(asked[m]) == 0 {
			t.Errorf("%s was not tried", m)
		}
		for _, path := range asked[m] {
			if strings.Count(path, "/") != 5 || !strings.HasPrefix(path, "/none-") {
				t.Errorf("%s asked for %s", m, path)
			}
		}
	}
}

// The address that is requested is one that really reaches the fallback.
func TestFallbackAddress(t *testing.T) {
	var asked []string
	s := withFallback(access.Public, func(w http.ResponseWriter, r *http.Request) {
		if !namesMethod(r) {
			note(&asked, r.URL.Path)
		}
		frontPage(w, r)
	}, "GET /{a}/{b}/{c}/x/{$}")
	s.Requests[theFallback] = Request{Shows: "front page"}
	wantTitles(t, "address", s)
	if len(asked) != 1 || strings.Count(asked[0], "/") != 6 {
		t.Errorf("want one address with six segments, got %q", asked)
	}
	first := asked[0]
	check(s)
	if len(asked) != 2 || asked[1] == first {
		t.Errorf("the address must be new each time: %q", asked)
	}
}

func TestFallbackPattern(t *testing.T) {
	for _, text := range []string{"/ (fallback)", "GET / (fallback)", "example.test/ (fallback)", "GET example.test/ (fallback)"} {
		if p, err := parsePattern(text); err != nil || !p.fallback || p.String() != text {
			t.Errorf("%q: %+v, %v", text, p, err)
		}
	}
	for _, text := range []string{"/api/ (fallback)", "GET /api (fallback)", " (fallback)", "GET (fallback)", "/ (fallback) (fallback)"} {
		if p, err := parsePattern(text); err == nil && p.fallback {
			t.Errorf("%q: %+v", text, p)
		}
	}
	root, _ := parsePattern("GET /")
	other, _ := parsePattern(theFallback)
	if root == other || pathOf(theFallback) != "/" {
		t.Error("the fallback is not the root")
	}
	s := withMore()
	s.Routes = append(s.Routes, "/api/ (fallback)")
	r := check(s)
	if r.green() {
		t.Errorf("want red:\n%s", r)
	}
}

func TestServing(t *testing.T) {
	for _, tt := range []struct {
		pattern, path string
		want          bool
	}{
		{"GET /", "/x", true}, {"GET /{$}", "/x", false}, {"GET /{$}", "/", true}, {"/a", "/a", true}, {"POST /a", "/a/", true}, {"/a", "/a/b", false},
		{"/a/", "/a/b", true}, {"/a/{$}", "/a/b", false}, {"/a/{$}", "/a", true}, {"/{x}", "/a", true}, {"/{x}", "/a/b", false}, {"/{x}/b", "/a/b", true},
		{"/{x}/b", "/a/c", false}, {"/{x...}", "/a/b/c", true}, {"/a/{x...}", "/a", true}, {"/a/{x...}", "/b", false}, {"/{x}.txt", "/a", true},
		{"/{id:[0-9]+}", "/a", true}, {"/:id", "/a", true}, {"/*", "/a/b", true}, {"/%61", "/a", true}, {"/A", "/a", true}, {"/a/b", "/a%2Fb", false},
		{"other.test/a", "/a", false}, {"APP.test/a", "/a", true}, {"GET / (fallback)", "/a", false}, {"no pattern", "/a", false},
	} {
		r := &runner{spec: Spec{Routes: []string{tt.pattern}}}
		if got := r.serving("app.test:8080", tt.path) != ""; got != tt.want {
			t.Errorf("%s on %s: %v", tt.pattern, tt.path, got)
		}
	}
	for host, want := range map[string]string{"a.test": "a.test", "a.test:80": "a.test", "[::1]": "[::1]", "[::1]:80": "[::1]"} {
		if got := withoutPort(host); got != want {
			t.Errorf("%s: %s", host, got)
		}
	}
}
