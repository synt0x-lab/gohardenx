package app

import (
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/adapters/chiroute"
	"github.com/synt0x-lab/gohardenx/attack"
	"github.com/synt0x-lab/gohardenx/examples/internal/sampletest"
	"github.com/synt0x-lab/gohardenx/examples/internal/store"
)

func TestSecurity(t *testing.T) { attack.Run(t, newSpec(t, "")) }

// Each defence, and the routes where an attack notices its loss.
func TestDefences(t *testing.T) {
	const read, write, remove = "GET /notes/{id}/{$}", "POST /notes/{id}/{$}", "DELETE /notes/{id}/{$}"
	private := []string{"GET /account", "GET /notes", read, "GET /export/{id}", "GET /admin/users"} // with personal data
	// What guard does.
	basic := func(defence string, routes ...string) attack.Proof {
		return attack.Proof{Defence: defence, Routes: routes, Runs: []string{defence}}
	}
	attack.ProveRoutes(t, newSpec,
		basic("headers", append([]string{"GET /login", "GET /admin/{$}"}, private...)...),
		basic("cache", private...),
		basic("csrf", write),
		basic("body", "POST /login", write),
		// The flags of guard.Cookie. The login has to use it.
		attack.Proof{Defence: "cookie", Routes: []string{"POST /login"}},
		// What the application does itself.
		attack.Proof{Defence: "owner-check", Routes: []string{read, write, remove, "GET /export/{id}", "GET /notes"}},
		attack.Proof{Defence: "admin-only", Routes: []string{"GET /admin/{$}", "GET /admin/users"}},
		attack.Proof{Unproven: "the answer is the same redirect with and without a login", Routes: []string{"POST /logout"}},
	)
}

// newSpec builds the application without the defence called off. The code that
// removes a defence exists only here, in a test file.
func newSpec(t *testing.T, off string) attack.Spec {
	g, trace := defaultGuards(), &attack.Trace{}
	switch off {
	case "owner-check":
		g.mayRead = func(store.User, store.Note) bool { return true }
		g.mayWrite = g.mayRead
	case "admin-only":
		g.isAdmin = func(store.User) bool { return true }
	}
	a := build(g)
	s := spec(t, a)
	s.Trace = trace
	switch off {
	case "", "owner-check", "admin-only":
	case "cookie":
		s.Target = attack.Handler(plainCookies(guarded(t, a)))
	default:
		s.Target = attack.Handler(attack.Without(t, guarded(t, a), trace, off))
	}
	return s
}

// guarded returns what a server also uses.
func guarded(t *testing.T, a *App) http.Handler {
	t.Helper()
	h, err := a.Handler()
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// plainCookies removes what guard.Cookie adds to the name and the value.
func plainCookies(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := httptest.NewRecorder()
		next.ServeHTTP(rec, r)
		answer := rec.Result()
		cookies := answer.Cookies()
		answer.Header.Del("Set-Cookie")
		maps.Copy(w.Header(), answer.Header)
		for _, c := range cookies {
			http.SetCookie(w, &http.Cookie{Name: c.Name, Value: c.Value, MaxAge: c.MaxAge})
		}
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
	})
}

func spec(t *testing.T, a *App) attack.Spec {
	routes, err := chiroute.Routes(a.Router)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]int{}
	actor := func(name, role, password string) attack.Actor {
		ids[name] = a.Store.AddUser(name, name+"@example.test", role, password)
		return attack.Actor{Name: name, Role: role, Sees: name + "@example.test", Login: func() (attack.Auth, error) {
			c := &http.Cookie{Name: "session", Value: a.Store.StartSession(ids[name])}
			return func(r *http.Request) error { r.AddCookie(c); return nil }, nil
		}}
	}
	return attack.Spec{
		Target:     attack.Handler(guarded(t, a)),
		Routes:     routes,
		LoginCheck: "GET /account",
		Actors:     []attack.Actor{actor("anna", "user", "correct-horse"), actor("ben", "user", ""), actor("root", "admin", "")},
		Rules: access.Rules{
			"GET /account":           access.SignedIn,
			"GET /notes":             access.SignedIn,
			"GET /notes/{id}/{$}":    access.AnyOf(access.Owner("note"), access.Roles("admin")),
			"POST /notes/{id}/{$}":   access.Owner("note"),
			"DELETE /notes/{id}/{$}": access.Owner("note"),
			"POST /login":            access.Public,
			"POST /logout":           access.SignedIn,
			"GET /admin/users":       access.Roles("admin").On("user"),
			"GET /login":             access.Public,
			"GET /admin/{$}":         access.Roles("admin"),
			"GET /export/{id}":       access.AnyOf(access.Owner("export"), access.Roles("admin")),
		},
		Requests: map[string]attack.Request{
			"GET /admin/{$}":       {Shows: "Administration"},
			"POST /login":          {Body: attack.Form(url.Values{"name": {"anna"}, "password": {"correct-horse"}}), MaxBody: maxBody},
			"POST /notes/{id}/{$}": {Body: attack.Form(url.Values{"text": {attack.Marker}}), MaxBody: maxBody},
		},
		Objects: map[string]attack.Object{
			"note": {Read: "GET /notes/{id}/{$}", Missing: attack.Params{"id": "999999"}, New: func(owner, marker string) (attack.Params, error) {
				return attack.Params{"id": strconv.Itoa(a.Store.AddNote(ids[owner], marker))}, nil
			}},
			// Here {id} is "17.json", so it is an object of its own.
			"export": {Read: "GET /export/{id}", Missing: attack.Params{"id": "999999" + ".json"}, New: func(owner, marker string) (attack.Params, error) {
				return attack.Params{"id": strconv.Itoa(a.Store.AddNote(ids[owner], marker)) + ".json"}, nil
			}},
			"user": {Read: "GET /admin/users", ReadAs: "root", New: func(_, marker string) (attack.Params, error) {
				return attack.Params{"id": strconv.Itoa(a.Store.AddUser(marker, "", "user", ""))}, nil
			}},
		},
	}
}

func TestWiring(t *testing.T) { sampletest.Wiring(t, "security_test.go", "spec") }

// A faulty version: no check of the owner or of the role, and a route without a rule.
func TestFaulty(t *testing.T) {
	sampletest.Faulty(t)
	g := defaultGuards()
	g.mayRead = func(store.User, store.Note) bool { return true }
	g.mayWrite = g.mayRead
	g.isAdmin = func(store.User) bool { return true }
	a := build(g)
	a.Router.Get("/debug", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("debug")) })
	attack.Run(t, spec(t, a))
}

// The complete application with one route more, which nobody wrote a rule for.
func TestNewRoute(t *testing.T) {
	sampletest.Faulty(t)
	a := New()
	a.Router.Get("/debug", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("debug")) })
	attack.Run(t, spec(t, a))
}

// Whoever forgets the fixed text gets a red test, not a silent one.
func TestForgottenText(t *testing.T) {
	sampletest.Faulty(t)
	s := newSpec(t, "")
	s.Objects["export"] = attack.Object{Read: "GET /export/{id}", New: s.Objects["note"].New, Missing: attack.Params{"id": "999999"}}
	attack.Run(t, s)
}

func TestRed(t *testing.T) {
	sampletest.Red(t, "TestFaulty", "GET /notes/{id}/{$}: somebody gets at an object of another user",
		"POST /notes/{id}/{$}: somebody gets at an object of another user", "DELETE /notes/{id}/{$}: somebody gets at an object of another user",
		"GET /notes: a list shows an object of another user", "GET /admin/users: somebody without the required role gets in", "GET /debug")
	sampletest.Red(t, "TestNewRoute", "GET /debug", "gohardenx: 1 broken, 0 inconclusive")
	sampletest.Red(t, "TestForgottenText", "GET /export/{id}: an allowed actor was turned away")
}
