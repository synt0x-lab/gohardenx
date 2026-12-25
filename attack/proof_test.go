package attack

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/synt0x-lab/gohardenx/access"
)

const (
	readDoc  = "GET /spaces/{space}/docs/{n}"
	writeDoc = "PUT /spaces/{space}/docs/{n}"
	adminNow = "GET /admin"
)

// proofApp has two routes that the owner check holds, and one that a role holds. early and
// late are a second check, before and after the owner check.
type proofApp struct {
	*tiny
	mayRead, mayWrite, early, late func(who, owner string) bool
	isAdmin                        func(who string) bool
	refuse                         int // the status
	sniff                          string
}

func newProofApp() *proofApp {
	owns := func(who, owner string) bool { return who == owner }
	all := func(string, string) bool { return true }
	a := &proofApp{tiny: newTiny(), mayRead: owns, mayWrite: owns, early: all, late: all,
		isAdmin: func(who string) bool { return who == "root" }, refuse: http.StatusNotFound, sniff: "nosniff"}
	doc := func(may *func(string, string) bool, h func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
		return a.in(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Content-Type-Options", a.sniff)
			owner := r.PathValue("space")
			key := owner + "/" + r.PathValue("n")
			if _, ok := a.docs[key]; !ok || !a.early(who(r), owner) || !(*may)(who(r), owner) || !a.late(who(r), owner) {
				w.WriteHeader(a.refuse)
				return
			}
			h(w, r, key)
		})
	}
	a.HandleFunc(readDoc, doc(&a.mayRead, func(w http.ResponseWriter, _ *http.Request, key string) { _, _ = io.WriteString(w, a.docs[key]) }))
	a.HandleFunc(writeDoc, doc(&a.mayWrite, func(_ http.ResponseWriter, r *http.Request, key string) {
		var in struct{ Text string }
		_ = json.NewDecoder(r.Body).Decode(&in)
		a.docs[key] = in.Text
	}))
	a.HandleFunc(adminNow, a.in(func(w http.ResponseWriter, r *http.Request) {
		if !a.isAdmin(who(r)) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = io.WriteString(w, "administration")
	}))
	return a
}

func (a *proofApp) spec(tr *Trace) Spec {
	s := docsSpec(a.tiny)
	s.Routes = a.Routes()
	// Only X-Content-Type-Options is checked.
	delete(s.SkipChecks, Headers)
	for _, c := range headerChecks[1:] {
		s.SkipChecks[c.name] = "not what these tests are about"
	}
	s.Target = Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		a.ServeHTTP(w, r)
	}))
	s.Rules[adminNow] = access.Roles("admin")
	s.Requests[adminNow] = Request{Shows: "administration"}
	s.Trace = tr
	return s
}

func everyone(string, string) bool { return true }
func ownerOnly(who, o string) bool { return who == o }

// traced replaces the owner check by code that reports itself.
func traced(tr *Trace, name string) func(string, string) bool {
	return func(string, string) bool { tr.Ran(name); return true }
}

var proofCase = flag.String("proof-case", "", "run one case of TestProofCase, most of which are meant to fail")

// proofCases are builds and proofs with the output that they must have.
var proofCases = map[string]struct {
	run   func(t *testing.T)
	green bool
	want  []string
	not   []string
}{
	// The table of verdicts.
	"broken, no Runs": {proving(func(a *proofApp, _ *Trace) { a.mayRead = everyone }, false, Proof{Defence: "owner", Routes: []string{readDoc}}), true,
		[]string{"GUARDED  owner: without it, these are broken\n", "GHX-ACCESS-04  " + readDoc,
			"because Runs is empty:\n", "owner on " + readDoc + "\n", "no proof names them:\n", "GET /me\n", adminNow + "\n", writeDoc + "\n"}, []string{"UNGUARDED", "UNPROVEN"}},
	"broken, no Runs, silent Trace": {proving(func(a *proofApp, _ *Trace) { a.mayRead = everyone }, true, Proof{Defence: "owner", Routes: []string{readDoc}}), true,
		[]string{"GUARDED  owner:", "owner on " + readDoc}, []string{"UNGUARDED", "UNPROVEN"}},
	"broken, all ran": {proving(func(a *proofApp, tr *Trace) { a.mayRead = traced(tr, "owns") }, true, Proof{Defence: "owner", Routes: []string{readDoc}, Runs: []string{"owns"}}), true,
		[]string{"GUARDED  owner:"}, []string{"UNGUARDED", "UNPROVEN", "Runs is empty"}},
	"broken, one did not run": {proving(func(a *proofApp, tr *Trace) { a.mayRead = traced(tr, "owns") }, true, Proof{Defence: "owner", Routes: []string{readDoc}, Runs: []string{"owns", "audit"}}), false,
		[]string{"UNPROVEN  owner: an attack succeeds without it, but did not reach the code in its place (audit)\n", "on:  " + readDoc}, []string{"\nGUARDED", "UNGUARDED"}},
	"broken, ran only for the owner": {proving(func(a *proofApp, tr *Trace) {
		a.mayRead = func(who, owner string) bool {
			if who == owner {
				tr.Ran("owns")
			}
			return true
		}
	}, true, Proof{Defence: "owner", Routes: []string{readDoc}, Runs: []string{"owns"}}), false,
		[]string{"UNPROVEN  owner: an attack succeeds without it, but did not reach"}, []string{"\nGUARDED"}},
	"broken, ran on another route": {proving(func(a *proofApp, tr *Trace) { a.mayRead, a.mayWrite = everyone, traced(tr, "owns") }, true,
		Proof{Defence: "owner", Routes: []string{readDoc, writeDoc}, Runs: []string{"owns"}}), false,
		[]string{"UNPROVEN  owner: an attack succeeds without it, but did not reach", "on:  " + readDoc + "\n", "\nGUARDED  owner:", "GHX-ACCESS-04  " + writeDoc}, nil},
	"held, no Trace": {proving(func(*proofApp, *Trace) {}, false, Proof{Defence: "owner", Routes: []string{readDoc}}), false,
		[]string{"UNGUARDED  owner: the attacks do not succeed without it either\n", "on:  " + readDoc + "\n", "or the application does not use what was taken out."},
		[]string{"\nGUARDED", "UNPROVEN", "Nothing reported itself"}},
	"held, silent Trace": {proving(func(*proofApp, *Trace) {}, true, Proof{Defence: "owner", Routes: []string{readDoc}}), false,
		[]string{"UNGUARDED  owner:", "Nothing reported itself to Spec.Trace."}, []string{"\nGUARDED", "UNPROVEN"}},
	"held, ran, no Runs": {proving(func(a *proofApp, tr *Trace) { a.mayRead, a.late = traced(tr, "owns"), ownerOnly }, true, Proof{Defence: "owner", Routes: []string{readDoc}}), false,
		[]string{"UNGUARDED  owner:", "reached the code in its place (owns), so the application uses it"}, []string{"\nGUARDED", "UNPROVEN", "does not use what was taken out"}},
	"held, all ran": {proving(func(a *proofApp, tr *Trace) { a.mayWrite, a.late = traced(tr, "owns"), ownerOnly }, true, Proof{Defence: "owner", Routes: []string{writeDoc}, Runs: []string{"owns"}}), false,
		[]string{"UNGUARDED  owner:", "reached the code in its place (owns), so the application uses it"}, []string{"\nGUARDED", "UNPROVEN"}},
	"held, did not run, write": {proving(func(a *proofApp, tr *Trace) { a.mayWrite, a.early = traced(tr, "owns"), ownerOnly }, true, Proof{Defence: "owner", Routes: []string{writeDoc}, Runs: []string{"owns"}}), false,
		[]string{"UNPROVEN  owner: no attack reached the code in its place (owns)\n", "Something refused the requests earlier"}, []string{"\nGUARDED", "UNGUARDED"}},
	// The owner opens the page by a link. That is no attack on the owner check.
	"held, did not run, read": {proving(func(a *proofApp, tr *Trace) { a.mayRead, a.early = traced(tr, "owns"), ownerOnly }, true, Proof{Defence: "owner", Routes: []string{readDoc}, Runs: []string{"owns"}}), false,
		[]string{"UNPROVEN  owner: no attack reached the code in its place (owns)\n"}, []string{"\nGUARDED", "UNGUARDED"}},
	"cannot be judged": {proving(func(a *proofApp, tr *Trace) { a.mayRead, a.late, a.refuse = traced(tr, "owns"), ownerOnly, 500 }, true, Proof{Defence: "owner", Routes: []string{readDoc}, Runs: []string{"owns"}}), false,
		[]string{"UNPROVEN  owner: without it, no attack succeeded, but some could not be judged\n", "on:  " + readDoc, "Without owner:", "INCONCLUSIVE  " + readDoc}, []string{"\nGUARDED", "UNGUARDED"}},

	// Only requests of attacks count.
	"ran only in New": {func(t *testing.T) {
		ProveRoutes(t, func(_ *testing.T, off string) Spec {
			a, tr := newProofApp(), &Trace{}
			s := a.spec(tr)
			if off != "" {
				a.mayWrite = everyone
				o := s.Objects["doc"]
				create := o.New
				o.New = func(owner, marker string) (Params, error) { tr.Ran("owns"); return create(owner, marker) }
				s.Objects["doc"] = o
				login := s.Actors[1].Login
				s.Actors[1].Login = func() (Auth, error) {
					tr.Ran("owns")
					auth, err := login()
					return func(r *http.Request) error { tr.Ran("owns"); return auth(r) }, err
				}
			}
			return s
		}, Proof{Defence: "owner", Routes: []string{writeDoc}, Runs: []string{"owns"}})
	}, false, []string{"UNPROVEN  owner: an attack succeeds without it, but did not reach"}, []string{"\nGUARDED"}},

	// A missing object is only asked for to compare the answers.
	"ran only for a missing object": {func(t *testing.T) {
		build := building(func(a *proofApp, _ *Trace) { a.early = ownerOnly }, true, nil)
		ProveRoutes(t, func(t *testing.T, off string) Spec {
			s := build(t, off)
			do := s.Target.do
			s.Target.do = func(r *http.Request) exchange {
				if off != "" && strings.HasSuffix(r.URL.Path, "/docs/0") {
					s.Trace.Ran("owns")
				}
				return do(r)
			}
			return s
		}, Proof{Defence: "owner", Routes: []string{readDoc}, Runs: []string{"owns"}})
	}, false, []string{"UNPROVEN  owner: no attack reached the code in its place (owns)\n"}, []string{"UNGUARDED"}},

	// One route is enough for Prove, and not for ProveRoutes.
	"one of two": {proving(func(a *proofApp, _ *Trace) { a.mayRead = everyone }, false, Proof{Defence: "owner", Routes: []string{readDoc, writeDoc}}), false,
		[]string{"\nGUARDED  owner:", "GHX-ACCESS-04  " + readDoc, "UNGUARDED  owner:", "on:  " + writeDoc + "\n"}, []string{"UNPROVEN"}},
	"one of two, Prove": {func(t *testing.T) {
		Prove(t, building(func(a *proofApp, _ *Trace) { a.mayRead = everyone }, false, nil), "owner")
	}, true, []string{"\nGUARDED  owner:"}, []string{"UNGUARDED", "UNPROVEN"}},

	// Every route is named, also if the text is the same.
	"unguarded on both": {proving(func(*proofApp, *Trace) {}, false, Proof{Defence: "owner", Routes: []string{readDoc, writeDoc}}), false,
		[]string{"UNGUARDED  owner:", "on:  " + readDoc + "\n" + writeDoc + "\n"}, []string{"\nGUARDED"}},
	"unproven on both": {proving(func(a *proofApp, tr *Trace) {
		a.mayRead, a.mayWrite, a.early = traced(tr, "owns"), traced(tr, "owns"), ownerOnly
	}, true, Proof{Defence: "owner", Routes: []string{readDoc, writeDoc}, Runs: []string{"owns"}}), false,
		[]string{"UNPROVEN  owner: no attack reached", "on:  " + readDoc + "\n" + writeDoc + "\n"}, []string{"\nGUARDED", "UNGUARDED"}},

	// Proofs with the same defence share a build, and only the named routes are attacked.
	"one build": {func(t *testing.T) {
		builds := map[string]int{}
		var sent []string
		build := building(func(a *proofApp, _ *Trace) { a.mayRead, a.mayWrite = everyone, everyone }, false, builds)
		ProveRoutes(t, func(t *testing.T, off string) Spec {
			s := build(t, off)
			do := s.Target.do
			s.Target.do = func(r *http.Request) exchange {
				if off != "" {
					note(&sent, r.Method+" "+strings.SplitN(r.URL.Path, "/", 3)[1])
				}
				return do(r)
			}
			return s
		}, Proof{Defence: "owner", Routes: []string{readDoc}}, Proof{Defence: "owner", Routes: []string{writeDoc}})
		slices.Sort(sent)
		if !maps.Equal(builds, map[string]int{"": 1, "owner": 1}) || !slices.Equal(sent, []string{"GET me", "GET spaces", "HEAD spaces", "POST spaces", "PUT spaces"}) {
			t.Errorf("builds %v, requests to %q", builds, sent)
		}
	}, true, []string{"\nGUARDED  owner:"}, nil},

	// What is about an answer.
	"header": {proving(func(a *proofApp, _ *Trace) { a.sniff = "" }, false, Proof{Defence: "owner", Routes: []string{readDoc}}), true,
		[]string{"\nGUARDED  owner:", "GHX-HEADER-01  " + readDoc}, nil},
	"header, ran for anybody": {proving(func(a *proofApp, tr *Trace) {
		a.sniff = ""
		a.early = func(who, owner string) bool {
			if who == owner {
				tr.Ran("headers")
			}
			return true
		}
	}, true, Proof{Defence: "owner", Routes: []string{readDoc}, Runs: []string{"headers"}}), true, []string{"\nGUARDED  owner:"}, nil},
	"only an error page lacks it": {proving(func(a *proofApp, _ *Trace) {
		h := a.mayRead
		a.mayRead = func(who, owner string) bool {
			a.sniff = map[bool]string{true: "nosniff"}[h(who, owner)]
			return h(who, owner)
		}
	}, false, Proof{Defence: "owner", Routes: []string{readDoc}}), false,
		[]string{"UNPROVEN  owner: no attack succeeded; only answers that are not about this defence lack something\n"}, []string{"\nGUARDED", "UNGUARDED"}},

	// Mistakes in the proofs, and in the build.
	"no proofs":      {proving(nil, false), false, []string{"ProveRoutes needs at least one Proof"}, []string{"complete"}},
	"no Defence":     {proving(nil, false, Proof{Routes: []string{readDoc}}), false, []string{"Proof number 1 needs a Defence"}, []string{"complete"}},
	"no Routes":      {proving(nil, false, Proof{Defence: "owner"}), false, []string{"the Proof of owner needs Routes"}, []string{"complete"}},
	"empty Runs":     {proving(nil, true, Proof{Defence: "owner", Routes: []string{readDoc}, Runs: []string{""}}), false, []string{"has an empty name in Runs"}, []string{"complete"}},
	"no method":      {proving(nil, false, Proof{Defence: "owner", Routes: []string{"/spaces"}}), false, []string{`names "/spaces"; a route needs a method`}, []string{"complete"}},
	"twice":          {proving(nil, false, Proof{Defence: "owner", Routes: []string{readDoc}}, Proof{Defence: "owner", Routes: []string{"GET  /spaces/{space}/docs/{n}"}}), false, []string{"the Proof of owner names " + readDoc + " twice"}, []string{"complete"}},
	"unknown route":  {proving(nil, false, Proof{Defence: "owner", Routes: []string{"GET /nowhere"}}), false, []string{"UNPROVEN  owner names GET /nowhere, which has no rule, or is not in Routes"}, []string{"without owner"}},
	"left out route": {proofOfLeftOut, false, []string{"UNPROVEN  owner names " + adminNow + ", which LeftOut leaves out"}, []string{"without owner"}},
	"Runs without Trace": {proving(func(a *proofApp, _ *Trace) { a.mayRead = everyone }, false, Proof{Defence: "owner", Routes: []string{readDoc}, Runs: []string{"owns"}}), false,
		[]string{"UNPROVEN  owner: its Proof has Runs, and that needs Spec.Trace"}, []string{"\nGUARDED"}},
	"complete application uses the replacement": {func(t *testing.T) { ProveRoutes(t, incomplete, Proof{Defence: "owner", Routes: []string{readDoc}}) }, false,
		[]string{"UNPROVEN  the complete application runs code that takes the place of a defence (owns)"}, []string{"\nGUARDED", "without owner"}},
	"complete application uses the replacement, Prove": {func(t *testing.T) { Prove(t, incomplete, "owner") }, false,
		[]string{"UNPROVEN  the complete application runs code that takes the place of a defence (owns)"}, []string{"\nGUARDED", "without owner"}},
	"complete application is not green": {func(t *testing.T) {
		ProveRoutes(t, func(*testing.T, string) Spec {
			a := newProofApp()
			a.mayRead = everyone
			return a.spec(nil)
		}, Proof{Defence: "owner", Routes: []string{readDoc}})
	}, false, []string{"UNPROVEN  the complete application is not green"}, []string{"\nGUARDED", "without owner"}},
	"build panics": {func(t *testing.T) {
		ProveRoutes(t, func(_ *testing.T, off string) Spec {
			if off != "" {
				panic("password hunter2")
			}
			return newProofApp().spec(nil)
		}, Proof{Defence: "owner", Routes: []string{readDoc}})
	}, false, []string{"UNPROVEN  owner: the application did not start"}, []string{"\nGUARDED", "hunter2"}},
	"route is gone": {func(t *testing.T) {
		ProveRoutes(t, func(_ *testing.T, off string) Spec {
			s := newProofApp().spec(nil)
			if off != "" {
				delete(s.Rules, writeDoc)
			}
			return s
		}, Proof{Defence: "owner", Routes: []string{writeDoc}})
	}, false, []string{"UNPROVEN  owner: without it, the route was not attacked"}, []string{"\nGUARDED", "UNGUARDED"}},
	"exception": {func(t *testing.T) {
		ProveRoutes(t, func(*testing.T, string) Spec {
			s := newProofApp().spec(nil)
			s.Rules[adminNow] = access.Nobody
			s.Exceptions = []Exception{{Route: adminNow, Finding: "GHX-ACCESS-08", Actors: []string{"root"}, Reason: "soon", Until: "2999-01-01"}}
			return s
		}, Proof{Defence: "owner", Routes: []string{adminNow}})
	}, false, []string{"UNPROVEN  owner: attacks succeed only where an exception accepts them anyway"}, []string{"\nGUARDED", "UNGUARDED"}},

	// The report of the complete application shows what was left out, also when all is well.
	"left out, green":        {func(t *testing.T) { ProveRoutes(t, leavingOut, Proof{Defence: "owner", Routes: []string{readDoc}}) }, true, leftOutText, nil},
	"left out, green, Prove": {func(t *testing.T) { Prove(t, leavingOut, "owner") }, true, leftOutText, nil},

	// Prove tells more with a Trace, and never less.
	"Prove, broken, silent Trace": {func(t *testing.T) {
		Prove(t, building(func(a *proofApp, _ *Trace) { a.mayRead = everyone }, true, nil), "owner")
	}, true, []string{"\nGUARDED  owner:"}, []string{"UNPROVEN"}},
	"Prove, held, no Trace": {func(t *testing.T) { Prove(t, building(func(*proofApp, *Trace) {}, false, nil), "owner") }, false,
		[]string{"UNGUARDED  owner: the attacks do not succeed without it either\n", "does not use what was taken out."}, []string{"Nothing reported itself"}},
	"Prove, held, silent Trace": {func(t *testing.T) { Prove(t, building(func(*proofApp, *Trace) {}, true, nil), "owner") }, false,
		[]string{"UNGUARDED  owner:", "Nothing reported itself to Spec.Trace."}, nil},
	"Prove, held, ran": {func(t *testing.T) {
		Prove(t, building(func(a *proofApp, tr *Trace) { a.mayRead, a.late = traced(tr, "owns"), ownerOnly }, true, nil), "owner")
	}, false, []string{"UNGUARDED  owner:", "reached the code in its place (owns)"}, []string{"does not use what was taken out"}},
}

// building returns a build for one defence, "owner". change takes it out.
func building(change func(*proofApp, *Trace), withTrace bool, count map[string]int) func(*testing.T, string) Spec {
	return func(t *testing.T, off string) Spec {
		if count != nil {
			count[off]++
		}
		a := newProofApp()
		var tr *Trace
		if withTrace {
			tr = &Trace{}
		}
		switch off {
		case "":
		case "owner":
			change(a, tr)
		default:
			t.Fatalf("unknown defence %q", off)
		}
		return a.spec(tr)
	}
}

func proving(change func(*proofApp, *Trace), withTrace bool, proofs ...Proof) func(*testing.T) {
	return func(t *testing.T) { ProveRoutes(t, building(change, withTrace, nil), proofs...) }
}

var leftOutText = []string{"checks held, 1 of 4 routes left out\n", "Left out, as LeftOut says", "tested elsewhere\n" + adminNow + "\n", "\nGUARDED  owner:"}

func leavingOut(t *testing.T, off string) Spec {
	s := building(func(a *proofApp, _ *Trace) { a.mayRead = everyone }, false, nil)(t, off)
	delete(s.Rules, adminNow)
	delete(s.Requests, adminNow)
	s.LeftOut = []LeftOut{{Routes: []string{adminNow}, Reason: "tested elsewhere"}}
	return s
}

func proofOfLeftOut(t *testing.T) {
	ProveRoutes(t, func(*testing.T, string) Spec {
		s := newProofApp().spec(nil)
		delete(s.Rules, adminNow)
		delete(s.Requests, adminNow)
		s.LeftOut = []LeftOut{{Routes: []string{adminNow}, Reason: "tested elsewhere"}}
		return s
	}, Proof{Defence: "owner", Routes: []string{adminNow}})
}

func incomplete(*testing.T, string) Spec {
	a, tr := newProofApp(), &Trace{}
	owns := a.mayRead
	a.mayRead = func(who, owner string) bool { tr.Ran("owns"); return owns(who, owner) }
	return a.spec(tr)
}

func TestProofCase(t *testing.T) {
	if *proofCase == "" {
		t.Skip("run by TestProofCases")
	}
	proofCases[*proofCase].run(t)
}

func TestProofCases(t *testing.T) {
	for name, tt := range proofCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			out, err := exec.Command(os.Args[0], "-test.run=^TestProofCase$", "-test.v", "-proof-case="+name).CombinedOutput()
			var exit *exec.ExitError
			if err != nil && !errors.As(err, &exit) {
				t.Fatal(err)
			}
			if green := err == nil; green != tt.green || strings.Contains(string(out), "--- SKIP") {
				t.Errorf("green: %v, want %v", green, tt.green)
			}
			for _, s := range tt.want {
				if !strings.Contains(unindented(out), s) {
					t.Errorf("missing %q", s)
				}
			}
			for _, s := range tt.not {
				if strings.Contains(unindented(out), s) {
					t.Errorf("unexpected %q", s)
				}
			}
			if t.Failed() {
				t.Logf("output:\n%s", out)
			}
		})
	}
}

// unindented takes away the indentation of go test.
func unindented(out []byte) string {
	lines := strings.Split(string(out), "\n")
	for i := range lines {
		lines[i] = strings.TrimLeft(lines[i], " ")
	}
	return strings.Join(lines, "\n")
}

// Each kind of attack has requests of its own. The code in place of a defence must be
// reached by those that led to the finding.
func TestTraceByKind(t *testing.T) {
	forgedOnly := func(r *http.Request) bool {
		o := r.Header.Get("Origin")
		return o != "" && !strings.HasSuffix(o, "//localhost")
	}
	a, form := editor("POST")
	form = withLogin(form, a, "cookie")
	for id, tt := range map[string]struct {
		spec Spec
		when func(*http.Request) bool
		kind attackKind
	}{
		crossSiteWrite: {form, forgedOnly, fromForged},
		getWrites:      {opened(func(s map[string]string, key string) { s[key] = "cancelled" }), func(r *http.Request) bool { return r.Method == http.MethodGet }, fromLink},
		leakingList:    {lister(func(string, string) bool { return true }, func(s string) string { return s }), func(*http.Request) bool { return true }, onList},
		mixedIDs:       {newTracker("child", false).spec(), func(*http.Request) bool { return true }, withMix},
		foreignObject:  {docsSpec(newTiny().withDocs(false)), func(*http.Request) bool { return true }, onAccess},
	} {
		s := tt.spec
		s.Trace = &Trace{}
		do := s.Target.do
		s.Target.do = func(r *http.Request) exchange {
			if tt.when(r) {
				s.Trace.Ran("code")
			}
			return do(r)
		}
		r := check(s)
		found := false
		for _, f := range r.findings {
			if f.verdict != broken || f.id != id {
				continue
			}
			found = true
			if f.kind() != tt.kind || !r.ranFor(f)[f.route]["code"] || r.ran[tt.kind][f.route] == nil {
				t.Errorf("%s: the request of the attack on %s is not known: %v", id, f.route, r.ran)
			}
			if tt.kind != onAccess {
				other := *f
				other.id = foreignObject
				if tt.kind == fromForged && r.ranFor(&other)[f.route]["code"] {
					t.Errorf("%s: counted for other attacks too", id)
				}
			}
		}
		if !found {
			t.Errorf("%s: not found:\n%s", id, r)
		}
	}
	if f := (&finding{perRoute: true, id: noSniff}); f.kind() != "" {
		t.Error("a finding about an answer needs no attack")
	}
}

func TestTrace(t *testing.T) {
	var none *Trace
	none.Ran("a") // does nothing
	if called := false; none.during(func() { called = true }) != nil || !called || none.names() != nil {
		t.Error("nil")
	}
	tr := &Trace{}
	tr.Ran("before")
	got := tr.during(func() {
		var all sync.WaitGroup
		for i := range 20 {
			all.Go(func() { tr.Ran(fmt.Sprint(i % 3)) })
		}
		all.Wait()
	})
	tr.Ran("after")
	if !maps.Equal(got, map[string]bool{"0": true, "1": true, "2": true}) {
		t.Errorf("got %v", got)
	}
	if want := []string{"0", "1", "2", "after", "before"}; !slices.Equal(tr.names(), want) {
		t.Errorf("got %v", tr.names())
	}
	// Work in the background counts while a request is under way. The doc comment says so.
	stop, ran := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(ran)
		for {
			select {
			case <-stop:
				return
			case <-time.After(time.Millisecond):
				tr.Ran("job")
			}
		}
	}()
	if got := tr.during(func() { time.Sleep(50 * time.Millisecond) }); !got["job"] {
		t.Error("the job did not count")
	}
	close(stop)
	<-ran
}

func TestProveRoutesOnlyInTests(t *testing.T) {
	out, err := exec.Command("go", "run", "./testdata/realproof").CombinedOutput()
	if err == nil || !strings.Contains(string(out), "panic: attack: only available in a test binary") {
		t.Errorf("got %v\n%s", err, out)
	}
}
