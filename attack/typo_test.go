package attack

import (
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
)

// Only administrators may, says the rule. The application lets in whom lets says.
func audited(rule access.Rule, lets func(who, owner string) bool) Spec {
	s := opened(nil)
	a := newTiny()
	page := func(may func(who, owner string) bool) http.HandlerFunc {
		return a.in(func(w http.ResponseWriter, r *http.Request) {
			for key, text := range a.docs {
				if owner, n, _ := strings.Cut(key, "/"); n == r.PathValue("n") && may(who(r), owner) {
					_, _ = io.WriteString(w, text)
					return
				}
			}
			http.NotFound(w, r)
		})
	}
	a.HandleFunc("GET /show/{n}", page(func(who, owner string) bool { return who == owner || who == "root" }))
	a.HandleFunc(openDoc, page(lets))
	s.Target = Handler(a)
	all := a.spec()
	s.Actors = all.Actors
	o := all.Objects["doc"]
	o.Read, o.Missing = "GET /show/{n}", Params{"n": "999999"}
	s.Objects["doc"] = o
	s.Rules["GET /show/{n}"], s.Rules[openDoc] = access.AnyOf(access.Owner("doc"), access.Roles("admin")), rule
	return s
}

func TestOwnerIsNotAdministrator(t *testing.T) {
	const ownerTitle, roleTitle = "an owner without the required role gets in", "somebody without the required role gets in"
	admin := access.Roles("admin").On("doc")
	root := func(who, _ string) bool { return who == "root" }
	ownerToo := func(who, owner string) bool { return who == "root" || who == owner }
	wantTitles(t, "correct", audited(admin, root))
	wantTitles(t, "the owner may", audited(access.AnyOf(admin, access.Owner("doc")), ownerToo))
	r := wantTitles(t, "the owner gets in", audited(admin, ownerToo), ownerTitle)
	if text := r.String(); !strings.Contains(text, "GHX-ACCESS-03") || !strings.Contains(text, "as anna on a fresh doc of anna") {
		t.Errorf("no ID, or nothing to repeat:\n%s", r)
	}
	// Whoever gets at the objects of all others is reported for that, and not twice.
	r = wantTitles(t, "everybody gets in", audited(admin, func(string, string) bool { return true }), roleTitle)
	if len(r.findings) != 1 || !slices.Equal(r.findings[0].actors, []string{"anna", "ben"}) {
		t.Errorf("want anna and ben:\n%s", r)
	}
	// Only one of them does. The other is still tried with an own object.
	r = wantTitles(t, "one of each", audited(admin, func(who, owner string) bool { return who == "root" || who == "anna" || who == owner }), roleTitle, ownerTitle)
	for _, f := range r.findings {
		if want := map[string]string{roleTitle: "anna", ownerTitle: "ben"}[f.title]; !slices.Equal(f.actors, []string{want}) {
			t.Errorf("%s: want %s, got %v", f.title, want, f.actors)
		}
	}
	// An actor who cannot own one is left out.
	s := audited(admin, root)
	o := s.Objects["doc"]
	create := o.New
	o.Owners = []string{"ben", "root"}
	o.New = func(owner, marker string) (Params, error) {
		if owner == "anna" {
			return nil, io.EOF
		}
		return create(owner, marker)
	}
	s.Objects["doc"] = o
	wantTitles(t, "owners", s)
}

func TestMisspelledMissing(t *testing.T) {
	tells := func(s Spec) Spec { // 403 for a foreign document, 404 for none
		inner := s.Target.do
		s.Target.do = func(r *http.Request) exchange {
			out := inner(r)
			if strings.HasPrefix(r.URL.Path, "/docs/") && out.status == http.StatusNotFound && !strings.Contains(r.URL.Path, "999999") {
				out.status = http.StatusForbidden
			}
			return out
		}
		return s
	}
	with := func(missing Params) Spec {
		_, s := editor("POST")
		s.Routes = []string{"GET /me", "GET /docs/{n}"}
		delete(s.Rules, editDoc)
		s.Requests = nil
		o := s.Objects["doc"]
		o.Missing = missing
		s.Objects["doc"] = o
		return s
	}
	const useless, tellsTitle = "Missing does not fit the request", "a foreign object can be told from a missing one"
	wantTitles(t, "right", with(Params{"n": "999999"}))
	wantTitles(t, "right, tells", tells(with(Params{"n": "999999"})), tellsTitle)
	for _, s := range []Spec{with(Params{"nn": "999999"}), tells(with(Params{"nn": "999999"}))} {
		if r := wantTitles(t, "misspelled", s, useless); !strings.Contains(r.String(), "Missing of doc has {nn}, and the request uses {n} of it") {
			t.Errorf("the keys are not named:\n%s", r)
		}
	}
	wantTitles(t, "empty map", with(Params{}), useless)
	r := wantTitles(t, "one more", tells(with(Params{"n": "999999", "spce": "x"})), tellsTitle)
	if !slices.Equal(r.missingUnknown, []string{"doc: {spce}"}) || !strings.Contains(r.String(), "They may be misspelled:\n  doc: {spce}") {
		t.Errorf("the other key is not listed: %v", r.missingUnknown)
	}
	// Bound by another name, the name in New counts.
	s := with(Params{"n": "999999"})
	s.Rules["GET /docs/{n}"] = access.Owner("doc").Param("n", "doc", "n")
	wantTitles(t, "bound", s)
	s = with(Params{"id": "999999"})
	o := s.Objects["doc"]
	create := o.New
	o.New = func(owner, marker string) (Params, error) {
		p, err := create(owner, marker)
		p["id"] = p["n"]
		return p, err
	}
	s.Objects["doc"] = o
	s.Rules["GET /docs/{n}"] = access.Owner("doc").Param("n", "doc", "id")
	if r := check(s); strings.Contains(r.String(), useless) {
		t.Errorf("the name in New does not count:\n%s", r)
	}
}

func TestOwnerWithoutObjectInTheRequest(t *testing.T) {
	const title = "the request names no doc"
	for name, tt := range map[string]struct {
		shows bool // the answer shows the own document
		want  []string
	}{"list": {true, nil}, "nothing": {false, []string{title, "somebody gets at an object of another user"}}} {
		a := newTiny()
		a.HandleFunc(listDocs, a.in(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "documents")
			for _, key := range sortedKeys(a.docs) {
				if tt.shows && strings.HasPrefix(key, who(r)+"/") {
					_, _ = io.WriteString(w, a.docs[key])
				}
			}
		}))
		s := a.spec()
		s.Routes = a.Routes()
		s.Rules[listDocs] = access.Owner("doc")
		o := s.Objects["doc"]
		o.Read = listDocs
		s.Objects["doc"] = o
		if !tt.shows {
			o.Read = ""
			s.Objects["doc"] = o
			s.Requests[listDocs] = Request{Shows: "documents"}
		}
		wantTitles(t, name, s, tt.want...)
	}
}

// A write may be about all documents of the user. The change is the proof.
func TestOwnerWriteWithoutKey(t *testing.T) {
	const archive = "POST /archive"
	a, s := editor("POST")
	a.HandleFunc(archive, a.in(func(_ http.ResponseWriter, r *http.Request) {
		for key := range a.docs {
			if strings.HasPrefix(key, who(r)+"/") {
				a.docs[key] = "archived"
			}
		}
	}))
	s.Routes, s.Rules[archive] = append(s.Routes, archive), access.Owner("doc")
	wantTitles(t, "write", s)
}

func TestUnusedNames(t *testing.T) {
	form := func(p Params) Request { return Request{Body: Form(url.Values{"text": {Marker}}), Params: p} }
	for name, tt := range map[string]struct {
		change func(*Spec)
		want   string // empty is green
	}{
		"nothing": {func(*Spec) {}, ""},
		"Params":  {func(s *Spec) { s.Requests[editDoc] = form(Params{"nn": "1", "x": "2"}) }, "Request.Params has a key that is not used\n  reason:   the pattern, Query, Body and Header have no {nn}, {x}"},
		"Params, header": {func(s *Spec) {
			q := form(Params{"v": "1"})
			q.Header = map[string]string{"If-Match": "{v}"}
			s.Requests[editDoc] = q
		}, ""},
		"Params, query": {func(s *Spec) {
			q := form(Params{"v": "1"})
			q.Query = map[string]string{"v": "{v}"}
			s.Requests[editDoc] = q
		}, ""},
		"rule": {func(s *Spec) { s.Rules[editDoc] = access.Owner("doc").Param("nn", "doc", "n") },
			"Param in the rule names a placeholder that is not used"},
		"key in rule": {func(s *Spec) { s.Rules[editDoc] = access.Owner("doc").Param("n", "doc", "nn") }, "nothing fills {n}"},
		"object":      {func(s *Spec) { s.Objects["dco"] = Object{New: s.Objects["doc"].New} }, "the object dco is not used"},
		"object of a Param": {func(s *Spec) {
			s.Objects["dco"] = Object{New: s.Objects["doc"].New}
			s.Rules[editDoc] = access.Owner("doc").Param("v", "dco", "n")
			q := form(nil)
			q.Header = map[string]string{"If-Match": "{v}"}
			s.Requests[editDoc] = q
		}, ""},
		"object in lists": {func(s *Spec) { s.Objects["dco"] = s.Objects["doc"] }, ""},
		"rule twice":      {func(s *Spec) { s.Rules["GET  /me"] = access.Public }, "GET /me: Rules has this pattern twice"},
		"request twice": {func(s *Spec) {
			s.Requests["GET /me"], s.Requests["GET  /me"] = Request{}, Request{}
		}, "GET /me: Requests has this pattern twice"},
		"header twice": {func(s *Spec) {
			q := form(nil)
			q.Header = map[string]string{"X-A": "1", "x-a": "2"}
			s.Requests[editDoc] = q
		}, "Header has X-A twice"},
		"Read": {func(s *Spec) {
			o := s.Objects["doc"]
			o.Read = "GET /doc/{n}"
			s.Objects["doc"] = o
		}, "Read does not show the marker of a fresh doc"},
		"actor in exception": {func(s *Spec) {
			s.Rules[editDoc] = access.Public.On("doc")
			s.Exceptions = []Exception{{Route: editDoc, Finding: awayTitle, Actors: []string{"anonymos"}, Reason: "x", Until: "2999-01-01"}}
		}, "an exception is not needed"},
	} {
		_, s := editor("POST")
		tt.change(&s)
		if tt.want == "" {
			wantTitles(t, name, s)
			continue
		}
		wantProblem(t, s, tt.want)
	}
}

// The page with the token needs a value that the route itself does not.
func TestParamsOfTheTokenPage(t *testing.T) {
	a, s := editor("POST")
	a.HandleFunc("GET /forms/{form}", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `<input name="csrf" value="t">`)
	})
	s.Requests[editDoc] = Request{Body: Form(url.Values{"text": {Marker}}), Params: Params{"form": "edit"},
		Token: Token{From: "GET /forms/{form}", Field: "csrf"}}
	if r := check(s); strings.Contains(r.String(), "is not used") {
		t.Errorf("got:\n%s", r)
	}
	s.Requests[editDoc] = Request{Body: Form(url.Values{"text": {Marker}}), Params: Params{"form": "edit"},
		Token: Token{From: "GET /me", Field: "csrf", FromFor: map[string]string{"anna": "GET /forms/{form}"}}}
	if r := check(s); strings.Contains(r.String(), "is not used") {
		t.Errorf("FromFor, got:\n%s", r)
	}
}
