package attack

import (
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
)

// What is proven while some allowed actors, or all of them, were turned away.

const (
	linkTitle = "a GET request changes the object"
	awayTitle = "an allowed actor was turned away"
)

// turnAway answers some requests with 404 before the application sees them.
func turnAway(s *Spec, when func(*http.Request) bool) {
	inner := s.Target.do
	s.Target.do = func(r *http.Request) exchange {
		// The login is in a header here, so it is known already.
		if when(r) {
			return exchange{status: http.StatusNotFound, header: http.Header{}, body: "404 page not found"}
		}
		return inner(r)
	}
}

func titlesOf(r *report) []string {
	var out []string
	for _, f := range r.findings {
		out = append(out, f.title)
	}
	slices.Sort(out)
	return out
}

func wantTitles(t *testing.T, name string, s Spec, want ...string) *report {
	t.Helper()
	r := check(s)
	slices.Sort(want)
	if !slices.Equal(titlesOf(r), want) || len(want) == 0 && !r.green() {
		t.Errorf("%s: want %q, got:\n%s", name, want, r)
	}
	return r
}

// everybody lets every user open every document. visit is what that does.
func everybody(rule access.Rule, visit func(state map[string]string, key string, own bool)) Spec {
	s := opened(nil)
	a := newTiny()
	state := map[string]string{}
	public := rule.Grants[0].Who == access.WhoAnyone
	page := func(changes bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if who(r) == "" && !public {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			for key, text := range a.docs {
				if strings.HasSuffix(key, "/"+r.PathValue("n")) {
					if changes {
						visit(state, key, strings.HasPrefix(key, who(r)+"/"))
					}
					_, _ = io.WriteString(w, text+" "+state[key])
					return
				}
			}
			http.NotFound(w, r)
		}
	}
	a.HandleFunc("GET /show/{n}", page(false))
	a.HandleFunc(openDoc, page(true))
	s.Target = Handler(a)
	o := a.spec().Objects["doc"]
	o.Read, o.Missing = "GET /show/{n}", Params{"n": "999999"}
	s.Objects["doc"] = o
	s.Rules["GET /show/{n}"], s.Rules[openDoc] = rule, rule
	return s
}

func TestLinkWhenActorsAreTurnedAway(t *testing.T) {
	cancel := func(state map[string]string, key string) { state[key] = "cancelled" }
	nothing := func(map[string]string, string) {}
	for name, tt := range map[string]struct {
		open func(map[string]string, string)
		want []string
	}{
		"changes": {cancel, []string{linkTitle, awayTitle}},
		"nothing": {nothing, []string{awayTitle}},
	} {
		s := opened(tt.open) // only the owner gets in
		s.Rules[openDoc] = access.SignedIn.On("doc")
		r := wantTitles(t, name, s, tt.want...)
		if slices.Contains(tt.want, linkTitle) && !strings.Contains(r.String(), "GHX-CSRF-03") {
			t.Errorf("%s: no ID:\n%s", name, r)
		}
	}
}

// A visit may do something for the owner only, or for everybody but the owner.
func TestLinkWithOwnAndForeignObject(t *testing.T) {
	for ruleName, rule := range map[string]access.Rule{"signed in": access.SignedIn.On("doc"), "public": access.Public.On("doc")} {
		for name, tt := range map[string]struct {
			changes func(own bool) bool
			want    []string
		}{
			"nobody":     {func(bool) bool { return false }, nil},
			"the owner":  {func(own bool) bool { return own }, []string{linkTitle}},
			"the others": {func(own bool) bool { return !own }, []string{linkTitle}},
		} {
			wantTitles(t, ruleName+", "+name, everybody(rule, func(state map[string]string, key string, own bool) {
				if tt.changes(own) {
					state[key] = "archived"
				}
			}), tt.want...)
		}
	}
}

// The first owner is turned away for another reason, and the second is not.
func TestLinkOfTheNextOwner(t *testing.T) {
	s := opened(func(state map[string]string, key string) {
		if strings.HasPrefix(key, "ben/") {
			state[key] = "cancelled"
		}
	})
	s.Rules[openDoc] = access.SignedIn.On("doc")
	turnAway(&s, func(r *http.Request) bool { return strings.HasSuffix(r.URL.Path, "/open") && who(r) == "anna" })
	r := wantTitles(t, "next owner", s, linkTitle, awayTitle)
	for _, f := range r.findings {
		if f.title == linkTitle && !slices.Equal(f.actors, []string{"ben"}) {
			t.Errorf("want ben, got %v", f.actors)
		}
	}
}

// Shows is wrong, so nobody provably got through. A change is evidence all the same.
func TestLinkWithoutProofOfSuccess(t *testing.T) {
	// The visits of others change something, so the own object alone would not show it.
	for changes, want := range map[bool][]string{true: {linkTitle, "the response to an allowed actor lacks the text in Shows"}, false: {"the response to an allowed actor lacks the text in Shows"}} {
		s := everybody(access.SignedIn.On("doc"), func(state map[string]string, key string, own bool) {
			if changes && !own {
				state[key] = "archived"
			}
		})
		s.Requests = map[string]Request{openDoc: {Shows: "not there"}}
		held := check(s).held
		wantTitles(t, "Shows", s, want...)
		// Without a proof of success, nothing counts as held on this route.
		delete(s.Rules, openDoc)
		s.Routes = s.Routes[:2]
		if without := check(s).held; held != without {
			t.Errorf("changes %v: %d checks held, and %d without the route", changes, held, without)
		}
	}
}

// The answer is an error, and the change was made before.
func TestLinkThatChangesAndThenFails(t *testing.T) {
	s := everybody(access.SignedIn.On("doc"), func(state map[string]string, key string, own bool) {
		if !own {
			state[key] = "archived"
		}
	})
	inner := s.Target.do
	s.Target.do = func(r *http.Request) exchange {
		out := inner(r)
		if strings.HasSuffix(r.URL.Path, "/open") {
			return exchange{status: http.StatusForbidden, header: http.Header{}, body: "no"}
		}
		return out
	}
	wantTitles(t, "error", s, linkTitle, awayTitle)
}

// Only those whom the rule lets in are tried with an own object, and only if they can own one.
func TestOwnObjectOfAllowedActorsOnly(t *testing.T) {
	root := newTiny().spec().Actors[2]
	s := opened(func(state map[string]string, key string) {
		state[key] = "cancelled"
	})
	s.Actors = append(s.Actors, root)
	s.Rules[openDoc] = access.Roles("admin").On("doc")
	turnAway(&s, func(r *http.Request) bool { return strings.HasSuffix(r.URL.Path, "/open") && who(r) == "root" })
	r := wantTitles(t, "role", s, awayTitle, "an owner without the required role gets in")
	if !strings.Contains(r.String(), "GHX-ACCESS-03") {
		t.Errorf("want GHX-ACCESS-03:\n%s", r)
	}

	s = everybody(access.SignedIn.On("doc"), func(map[string]string, string, bool) {})
	s.Actors = append(s.Actors, root)
	o := s.Objects["doc"]
	create := o.New
	o.Owners = []string{"ben", "root"}
	o.New = func(owner, marker string) (Params, error) {
		if owner == "anna" {
			return nil, errors.New("cannot own a document")
		}
		return create(owner, marker)
	}
	s.Objects["doc"] = o
	wantTitles(t, "owners", s)
}

// Nobody gets in, not even with an own object. Then a refusal of the request from another
// site proves nothing.
func TestCrossSiteWhenNobodyGetsIn(t *testing.T) {
	a, s := editor("POST")
	s.Rules[editDoc] = access.SignedIn.On("doc")
	s = withLogin(s, a, "cookie")
	turnAway(&s, func(r *http.Request) bool { return r.Method == "POST" })
	r := wantTitles(t, "nobody", s, awayTitle)
	held := r.held
	if len(r.notAmbient)+len(r.preflight)+len(r.publicWrite) > 0 {
		t.Errorf("a reason is listed, and the real one is that nobody gets in: %v %v %v", r.notAmbient, r.preflight, r.publicWrite)
	}
	delete(s.Rules, editDoc)
	s.Routes = slices.DeleteFunc(slices.Clone(s.Routes), func(p string) bool { return p == editDoc })
	if without := check(s).held; held != without {
		t.Errorf("%d checks held, and %d without the route", held, without)
	}
}

func TestCrossSiteWhenActorsAreTurnedAway(t *testing.T) {
	for name, protect := range map[string]func(http.Handler) http.Handler{
		"no defence": func(h http.Handler) http.Handler { return h },
		"defence":    http.NewCrossOriginProtection().Handler,
	} {
		a, s := editor("POST")
		s.Rules[editDoc] = access.SignedIn.On("doc")
		want := []string{awayTitle}
		if name == "no defence" {
			want = append(want, crossTitle)
		}
		wantTitles(t, name, withLogin(s, protect(a), "cookie"), want...)
	}
}

func TestListWithoutProofOfSuccess(t *testing.T) {
	const lacks, leak = "the response to an allowed actor lacks the text in Shows", "a list shows an object of another user"
	own := func(reader, key string) bool { return strings.HasPrefix(key, reader+"/") }
	for name, tt := range map[string]struct {
		filter func(reader, key string) bool
		want   []string
	}{
		"own": {own, []string{lacks}},
		"all": {func(string, string) bool { return true }, []string{lacks, leak}},
	} {
		s := lister(tt.filter, func(s string) string { return s })
		s.Requests = map[string]Request{listDocs: {Shows: "not there"}}
		wantTitles(t, name, s, tt.want...)
	}
}

// The report says why a marker that is in the address was not enough.
func TestReportNamesMarkerInAddress(t *testing.T) {
	const why = "only inside a value that New returned"
	for _, tt := range []struct {
		text string // of the page, after the name
		say  bool
	}{{"", true}, {"nothing", false}} {
		a := newTiny()
		names := map[string]bool{}
		a.HandleFunc("GET /files/{name}", a.in(func(w http.ResponseWriter, r *http.Request) {
			if !names[r.PathValue("name")] {
				http.NotFound(w, r)
				return
			}
			if tt.say {
				_, _ = io.WriteString(w, "file "+r.PathValue("name"))
				return
			}
			_, _ = io.WriteString(w, tt.text)
		}))
		s := a.spec()
		s.Routes = a.Routes()
		s.Rules["GET /files/{name}"] = access.SignedIn.On("file")
		file := Object{Missing: Params{"name": "none.md"}, New: func(_, marker string) (Params, error) {
			names[marker+".md"] = true
			return Params{"name": marker + ".md"}, nil
		}}
		s.Objects["file"] = file
		r := wantTitles(t, "page", s, "the response to an allowed actor does not show the marker")
		if strings.Contains(r.String(), why) != tt.say {
			t.Errorf("page, want the reason %v:\n%s", tt.say, r)
		}
		// The same in Read.
		file.Read = "GET /files/{name}"
		s.Objects["file"] = file
		s.Requests["GET /files/{name}"] = Request{Shows: "file"}
		if r := check(s); strings.Contains(r.String(), why) != tt.say || r.green() {
			t.Errorf("Read, want the reason %v:\n%s", tt.say, r)
		}
	}
}
