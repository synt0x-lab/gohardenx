package app

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/adapters/ginroute"
	"github.com/synt0x-lab/gohardenx/attack"
	"github.com/synt0x-lab/gohardenx/examples/internal/sampletest"
	"github.com/synt0x-lab/gohardenx/examples/internal/store"
)

func TestSecurity(t *testing.T) { attack.Run(t, newSpec(t, "")) }

func TestDefences(t *testing.T) {
	attack.Prove(t, newSpec, "owner-check", "admin-only", "same-origin")
}

// newSpec builds the application without the defence called off. The code that
// removes a defence exists only here, in a test file.
func newSpec(t *testing.T, off string) attack.Spec {
	g := defaultGuards()
	switch off {
	case "":
	case "owner-check":
		g.mayRead = func(store.User, store.Note) bool { return true }
		g.mayWrite = g.mayRead
	case "admin-only":
		g.isAdmin = func(store.User) bool { return true }
	case "same-origin":
		g.sameOrigin = func(*http.Request) error { return nil }
	default:
		t.Fatalf("unknown defence %q", off)
	}
	return spec(t, build(g))
}

func spec(t *testing.T, a *App) attack.Spec {
	routes, err := ginroute.Routes(a.Engine)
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
		Target:     attack.Handler(a.Engine),
		Routes:     routes,
		LoginCheck: "GET /account",
		Actors:     []attack.Actor{actor("anna", "user", "correct-horse"), actor("ben", "user", ""), actor("root", "admin", "")},
		Rules: access.Rules{
			"GET /account":       access.SignedIn,
			"GET /notes":         access.SignedIn,
			"GET /notes/{id}":    access.AnyOf(access.Owner("note"), access.Roles("admin")),
			"POST /notes/{id}":   access.Owner("note"),
			"DELETE /notes/{id}": access.Owner("note"),
			"POST /login":        access.Public,
			"POST /logout":       access.SignedIn,
			"GET /admin/users":   access.Roles("admin").On("user"),
			"GET /export/{id}":   access.AnyOf(access.Owner("export"), access.Roles("admin")),
		},
		Requests: map[string]attack.Request{
			"POST /login":      {Body: attack.Form(url.Values{"name": {"anna"}, "password": {"correct-horse"}})},
			"POST /notes/{id}": {Body: attack.Form(url.Values{"text": {attack.Marker}})},
		},
		Objects: map[string]attack.Object{
			"note": {Read: "GET /notes/{id}", Missing: attack.Params{"id": "999999"}, New: func(owner, marker string) (attack.Params, error) {
				return attack.Params{"id": strconv.Itoa(a.Store.AddNote(ids[owner], marker))}, nil
			}},
			// Here {id} is "note-17", so it is an object of its own.
			"export": {Read: "GET /export/{id}", Missing: attack.Params{"id": "note-" + "999999"}, New: func(owner, marker string) (attack.Params, error) {
				return attack.Params{"id": "note-" + strconv.Itoa(a.Store.AddNote(ids[owner], marker))}, nil
			}},
			"user": {Read: "GET /admin/users", ReadAs: "root", New: func(_, marker string) (attack.Params, error) {
				return attack.Params{"id": strconv.Itoa(a.Store.AddUser(marker, "", "user", ""))}, nil
			}},
		},
	}
}

// guard.WithoutRules around an application that has none of these defences itself.
func TestWithoutRules(t *testing.T) {
	sampletest.Guarded(t, "POST /notes/{id}", func(t *testing.T) (http.Handler, attack.Spec) {
		g := defaultGuards()
		g.sameOrigin = func(*http.Request) error { return nil }
		a := build(g)
		return a.Engine, spec(t, a)
	})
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
	a.Engine.GET("/debug", func(c *gin.Context) { c.String(http.StatusOK, "debug") })
	attack.Run(t, spec(t, a))
}

// The complete application with one route more, which nobody wrote a rule for.
func TestNewRoute(t *testing.T) {
	sampletest.Faulty(t)
	a := New()
	a.Engine.GET("/debug", func(c *gin.Context) { c.String(http.StatusOK, "debug") })
	attack.Run(t, spec(t, a))
}

// Whoever forgets the fixed text gets a red test, not a silent one.
func TestForgottenText(t *testing.T) {
	sampletest.Faulty(t)
	s := newSpec(t, "")
	s.Objects["export"] = attack.Object{Read: "GET /export/{id}", New: s.Objects["note"].New, Missing: attack.Params{"id": "999999"}}
	attack.Run(t, s)
}

// Routes called after the first request sees an escaped colon as a parameter.
func TestLateRoutes(t *testing.T) {
	sampletest.Faulty(t)
	a := New()
	a.Engine.GET(`/info\:all`, func(c *gin.Context) { c.String(http.StatusOK, "info") })
	a.Engine.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	s := spec(t, a)
	s.Rules["GET /{all}"] = access.Public
	s.Requests["GET /{all}"] = attack.Request{Params: attack.Params{"all": "1"}}
	attack.Run(t, s)
}

func TestRed(t *testing.T) {
	sampletest.Red(t, "TestFaulty", "GET /notes/{id}: somebody gets at an object of another user",
		"POST /notes/{id}: somebody gets at an object of another user", "DELETE /notes/{id}: somebody gets at an object of another user",
		"GET /notes: a list shows an object of another user", "GET /admin/users: somebody without the required role gets in", "GET /debug")
	sampletest.Red(t, "TestNewRoute", "GET /debug", "gohardenx: 1 broken, 0 inconclusive")
	sampletest.Red(t, "TestForgottenText", "GET /export/{id}: an allowed actor was turned away")
	sampletest.Red(t, "TestLateRoutes", "GET /{all}")
}
