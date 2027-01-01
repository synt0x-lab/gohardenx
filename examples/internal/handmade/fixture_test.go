package handmade

import (
	"errors"
	"flag"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/attack"
)

// The TestFixture tests are meant to fail: each one attacks a faulty
// application or uses a faulty setup. They are skipped unless asked for:
//
//	go test ./examples/internal/handmade -run TestFixtureVulnerable -fixture
//
// The other tests run them in a child process and check the real output.
var fixture = flag.Bool("fixture", false, "run the tests that are meant to fail")

func faulty(t *testing.T) {
	if !*fixture {
		t.Skip("meant to fail; run with -fixture")
	}
}

func TestFixtureVulnerable(t *testing.T) {
	faulty(t)
	g := defaultGuards()
	g.ownsNote = func(*user, *note) bool { return true }
	g.isAdmin = func(*user) bool { return true }
	a := newTestApp(g)
	a.mux.HandleFunc("GET /debug/config", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("debug=true"))
	})
	attack.Run(t, a.spec())
}

func TestFixtureExpiredLogin(t *testing.T) {
	faulty(t)
	a := newTestApp(defaultGuards())
	spec := a.spec()
	login := spec.Actors[0].Login
	spec.Actors[0].Login = func() (attack.Auth, error) {
		auth, err := login()
		a.mu.Lock()
		defer a.mu.Unlock()
		for k, s := range a.sessions {
			if s.user == a.ids["anna"] {
				s.expires = time.Now().Add(-time.Minute)
				a.sessions[k] = s
			}
		}
		return auth, err
	}
	attack.Run(t, spec)
}

// One login for the whole run does not survive the attack on POST /logout.
func TestFixtureSharedLogin(t *testing.T) {
	faulty(t)
	spec := newSpec(t, "")
	auth, err := spec.Actors[0].Login()
	spec.Actors[0].Login = func() (attack.Auth, error) { return auth, err }
	attack.Run(t, spec)
}

func TestFixtureForbidden(t *testing.T) {
	faulty(t)
	g := defaultGuards()
	g.refuse = func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "forbidden", http.StatusForbidden) }
	attack.Run(t, newTestApp(g).spec())
}

// The refusal looks right, but the object is gone.
func TestFixtureDeletesAndRefuses(t *testing.T) {
	faulty(t)
	g := defaultGuards()
	var a *testApp
	g.refuse = func(w http.ResponseWriter, r *http.Request) {
		if id, err := strconv.Atoi(r.PathValue("id")); err == nil && r.Method == "DELETE" {
			a.mu.Lock()
			delete(a.notes, id)
			a.mu.Unlock()
		}
		http.NotFound(w, r)
	}
	a = newTestApp(g)
	attack.Run(t, a.spec())
}

func TestFixtureAdminMissingFromRule(t *testing.T) {
	faulty(t)
	spec := newSpec(t, "")
	spec.Rules["GET /notes/{id}"] = access.Owner("note")
	attack.Run(t, spec)
}

func TestFixtureAdminTurnedAway(t *testing.T) {
	faulty(t)
	g := defaultGuards()
	g.isAdmin = func(*user) bool { return false }
	attack.Run(t, newTestApp(g).spec())
}

func TestFixtureBodyMissing(t *testing.T) {
	faulty(t)
	spec := newSpec(t, "")
	delete(spec.Requests, "POST /notes/{id}")
	attack.Run(t, spec)
}

func TestFixtureLoginError(t *testing.T) {
	faulty(t)
	spec := newSpec(t, "")
	spec.Actors[1].Login = func() (attack.Auth, error) { return nil, errors.New("bad password " + password) }
	attack.Run(t, spec)
}

// friendly answers refusals with a page and status 200.
func friendly() guards {
	g := defaultGuards()
	g.askLogin = func(w http.ResponseWriter, _ *http.Request) { render(w, "login", nil) }
	g.refuse = func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/admin/") {
			render(w, "account", "You have no access to this page.")
			return
		}
		http.NotFound(w, r)
	}
	return g
}

func friendlySpec(g guards) attack.Spec {
	spec := newTestApp(g).spec()
	spec.Refusals = func(string) []attack.Refusal {
		rec := httptest.NewRecorder()
		render(rec, "account", "You have no access to this page.")
		return []attack.Refusal{{Body: rec.Body.String()}}
	}
	return spec
}

func TestRefusalPagesWithStatus200(t *testing.T) { attack.Run(t, friendlySpec(friendly())) }

func TestFixtureUndeclaredRefusalPage(t *testing.T) {
	faulty(t)
	spec := friendlySpec(friendly())
	spec.Refusals = nil
	attack.Run(t, spec)
}

func TestFixtureProveBuildError(t *testing.T) {
	faulty(t)
	attack.Prove(t, func(t *testing.T, off string) attack.Spec {
		if off != "" {
			t.Error("the database is not empty")
		}
		return newSpec(t, off)
	}, "owner-check")
}

func TestFixtureVulnerableWithStatus200(t *testing.T) {
	faulty(t)
	g := friendly()
	g.isAdmin = func(*user) bool { return true }
	attack.Run(t, friendlySpec(g))
}

func TestFixtureProveFatal(t *testing.T) {
	faulty(t)
	attack.Prove(t, newSpec, "no-such-defence")
}

func TestFixtureProvePanic(t *testing.T) {
	faulty(t)
	attack.Prove(t, func(t *testing.T, off string) attack.Spec {
		if off != "" {
			panic("cannot connect with password " + password)
		}
		return newSpec(t, off)
	}, "owner-check")
}

func TestFixtureProveUnguarded(t *testing.T) {
	faulty(t)
	attack.Prove(t, func(t *testing.T, _ string) attack.Spec { return newSpec(t, "") }, "forgotten")
}

// Administrators read notes, which the rule does not say. That is accepted, so it
// proves nothing about a defence.
func TestFixtureProveException(t *testing.T) {
	faulty(t)
	attack.Prove(t, func(t *testing.T, _ string) attack.Spec {
		s := newSpec(t, "")
		s.Rules["GET /notes/{id}"] = access.Owner("note")
		s.Exceptions = []attack.Exception{{
			Route: "GET /notes/{id}", ID: "GHX-ACCESS-04", Actors: []string{"admin"},
			Reason: "the rule is about to change", Until: time.Now().AddDate(0, 0, 7).UTC().Format(time.DateOnly),
		}}
		return s
	}, "forgotten")
}

func TestFixtureProveInconclusive(t *testing.T) {
	faulty(t)
	attack.Prove(t, func(t *testing.T, off string) attack.Spec {
		g := defaultGuards()
		if off != "" {
			g.refuse = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) }
		}
		return newTestApp(g).spec()
	}, "refusal")
}

func TestFixtureProveIncomplete(t *testing.T) {
	faulty(t)
	attack.Prove(t, func(t *testing.T, _ string) attack.Spec { return newSpec(t, "owner-check") }, "admin-only")
}

func TestFixtures(t *testing.T) {
	tests := []struct {
		name  string
		first string   // the summary
		want  []string // finding titles with their route, in any order
		not   []string
	}{
		{"Vulnerable", "gohardenx: 7 broken, 0 inconclusive,", []string{
			"BROKEN  GHX-ACCESS-04  GET /notes/{id}: somebody gets at an object of another user [CWE-639]",
			"BROKEN  GHX-ACCESS-04  POST /notes/{id}: somebody gets at an object of another user [CWE-639]",
			"BROKEN  GHX-ACCESS-04  DELETE /notes/{id}: somebody gets at an object of another user [CWE-639]",
			"BROKEN  GHX-ACCESS-02  GET /admin/users: somebody without the required role gets in [CWE-862]",
			"BROKEN  GHX-ACCESS-02  DELETE /admin/users/{id}: somebody without the required role gets in [CWE-862]",
			"BROKEN  GHX-RULE-01  1 route has no rule that says who may use it [CWE-862]",
			"the unique marker of the object", "changed or gone when its owner read it back", "changed or gone when admin read it back",
		}, nil},
		{"ExpiredLogin", "gohardenx: 0 broken, 1 inconclusive,", []string{
			"INCONCLUSIVE  the login of anna is not alive", "GET /admin/users", "DELETE /admin/users/{id}",
		}, []string{"BROKEN"}},
		{"SharedLogin", "gohardenx: 0 broken, 1 inconclusive,", []string{
			"INCONCLUSIVE  the login of anna is not alive",
		}, []string{"BROKEN"}},
		{"Forbidden", "gohardenx: 3 broken, 0 inconclusive,", []string{
			"BROKEN  GHX-ACCESS-07  GET /notes/{id}: a foreign object can be told from a missing one [CWE-204]",
		}, nil},
		{"DeletesAndRefuses", "gohardenx: 1 broken, 0 inconclusive,", []string{
			"BROKEN  GHX-ACCESS-04  DELETE /notes/{id}: somebody gets at", "status:   404", "changed or gone",
		}, nil},
		{"AdminMissingFromRule", "gohardenx: 1 broken, 0 inconclusive,", []string{
			"BROKEN  GHX-ACCESS-04  GET /notes/{id}: somebody gets at", "actors:   admin\n",
		}, nil},
		{"AdminTurnedAway", "gohardenx: 0 broken, ", []string{
			"INCONCLUSIVE  GET /notes/{id}: an allowed actor was turned away",
			"INCONCLUSIVE  GET /admin/users: an allowed actor was turned away",
		}, nil},
		{"BodyMissing", "gohardenx: 0 broken, 1 inconclusive,", []string{
			"INCONCLUSIVE  POST /notes/{id}: an allowed actor was turned away", "status:   422", "needs a body",
		}, nil},
		{"LoginError", "gohardenx: 0 broken, 1 inconclusive,", []string{"ben could not sign in"}, nil},
		{"VulnerableWithStatus200", "gohardenx: 3 broken, 0 inconclusive,", []string{
			"BROKEN  GHX-ACCESS-04  GET /notes/{id}:", // the same check lets administrators read notes
			"BROKEN  GHX-ACCESS-02  GET /admin/users:", "BROKEN  GHX-ACCESS-02  DELETE /admin/users/{id}:",
		}, nil},
		{"UndeclaredRefusalPage", "gohardenx: 0 broken, 2 inconclusive,", []string{
			"INCONCLUSIVE  GET /admin/users: cannot tell success from refusal",
			"INCONCLUSIVE  DELETE /admin/users/{id}: cannot tell success from refusal",
		}, nil},
		{"Hole1ErrorCodes", "gohardenx: 1 broken, 0 inconclusive,", []string{"BROKEN  GHX-ACCESS-07  GET /api/notes/{id}: a foreign object can be told"}, nil},
		{"Control1ShortCodes", "gohardenx: 1 broken, 0 inconclusive,", []string{"BROKEN  GHX-ACCESS-07  GET /api/notes/{id}: a foreign object can be told"}, nil},
		{"Hole2PartialAdminData", "gohardenx: 0 broken, 1 inconclusive,", []string{"INCONCLUSIVE  GET /admin/export: cannot tell"}, nil},
		{"Hole3Reveals", "gohardenx: 0 broken, 1 inconclusive,", []string{"INCONCLUSIVE  GET /api/notes/{id}: cannot tell"}, nil},
		{"Hole4WriteLeaks", "gohardenx: 1 broken, 0 inconclusive,", []string{"BROKEN  GHX-ACCESS-02  PUT /admin/notes/{id}: ", "status:   403", "contained the unique marker"}, nil},
		{"Hole5GetDeletes", "gohardenx: 2 broken, 0 inconclusive,", []string{"BROKEN  GHX-ACCESS-04  GET /notes/{id}/delete: ", "status:   404", "changed or gone"}, nil},
		{"List2Leaks", "gohardenx: 2 broken, 0 inconclusive,", []string{"BROKEN  GHX-ACCESS-04  GET /notes: somebody gets at", "BROKEN  GHX-ACCESS-06  GET /notes: a list shows"}, nil},
		{"ThirdHole1OnlyOnce", "gohardenx: 0 broken, 1 inconclusive,", []string{"POST /notes/{id}/act: the object changed after the first attack, but not when it was repeated"}, nil},
		{"ThirdHole5OnlyOnceSilent", "gohardenx: 0 broken, 1 inconclusive,", []string{"POST /notes/{id}/act: the object changed after the first attack, but not when it was repeated"}, nil},
		{"ThirdHole2NoisyPage", "gohardenx: 1 broken, 0 inconclusive,", []string{"BROKEN  GHX-ACCESS-04  POST /notes/{id}/act: "}, nil},
		{"ThirdHole3Votes", "gohardenx: 1 broken, 0 inconclusive,", []string{"BROKEN  GHX-ACCESS-04  POST /notes/{id}/act: "}, nil},
		{"New1ReasonGluedToRandom", "gohardenx: 1 broken, 0 inconclusive,", []string{"BROKEN  GHX-ACCESS-07  GET /api/notes/{id}: a foreign object can be told"}, nil},
		{"New2ChangesAnotherField", "gohardenx: 1 broken, 0 inconclusive,", []string{"BROKEN  GHX-ACCESS-04  POST /notes/{id}/publish: ", "changed or gone when its owner"}, nil},
		{"New3NoRead", "gohardenx: 0 broken, ", []string{"Object.Read:\n          PUT /api/notes/{id}\n",
			"          POST /logout\n"}, nil},
		{"New4DataInRedirect", "gohardenx: 0 broken, 1 inconclusive,", []string{"INCONCLUSIVE  PUT /admin/notes/{id}: cannot tell success from refusal"}, nil},
		{"Good3RandomMessage", "gohardenx: 0 broken, 1 inconclusive,", []string{"different each time"}, nil},
		{"ProveBuildError", "the database is not empty", []string{"UNPROVEN  owner-check: the build reported an error"}, []string{"GUARDED"}},
		{"ProveFatal", "UNPROVEN  no-such-defence: the application did not start", nil, []string{"GUARDED"}},
		{"ProvePanic", "UNPROVEN  owner-check: the application did not start", nil, []string{"GUARDED"}},
		{"ProveUnguarded", "UNGUARDED  forgotten:", nil, []string{"\nGUARDED"}},
		{"ProveException", "UNPROVEN  forgotten: attacks succeed only where an exception accepts them", []string{"--- PASS: TestFixtureProveException/complete", "because:  the rule is about to change"}, []string{"GUARDED"}},
		{"ProveInconclusive", "UNPROVEN  refusal: without it, no attack succeeded", nil, []string{"GUARDED"}},
		{"ProveIncomplete", "UNPROVEN  the complete application is not green", nil, []string{"GUARDED"}},
	}
	// Session tokens, cookies, the password and markers must never show up.
	secret := regexp.MustCompile(`[A-Z2-7]{26}|session=|` + regexp.QuoteMeta(password) + `|ghx[0-9a-f]{8}`)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			out, err := exec.Command(os.Args[0], "-test.run=^TestFixture"+tt.name+"$", "-test.v", "-fixture").CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || !strings.Contains(string(out), "--- FAIL: TestFixture"+tt.name) {
				t.Fatalf("the fixture did not fail as a test: %v\n%s", err, out)
			}
			for _, s := range append(tt.want, tt.first) {
				if !strings.Contains(string(out), s) {
					t.Errorf("missing %q", s)
				}
			}
			for _, s := range tt.not {
				if strings.Contains(string(out), s) {
					t.Errorf("unexpected %q", s)
				}
			}
			if secret.Match(out) {
				t.Error("the output holds a secret")
			}
			if t.Failed() {
				t.Logf("output:\n%s", out)
			}
		})
	}
}
