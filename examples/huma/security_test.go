package app

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/adapters/chiroute"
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
		g.sameOrigin = func(h http.Handler) http.Handler { return h }
	default:
		t.Fatalf("unknown defence %q", off)
	}
	return spec(t, build(g))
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
		Target:     attack.Handler(a.Router),
		Routes:     routes,
		LoginCheck: "GET /account",
		Actors:     []attack.Actor{actor("anna", "user", "correct-horse"), actor("ben", "user", ""), actor("root", "admin", "")},
		Rules: access.Rules{
			"GET /account":       access.SignedIn,
			"GET /notes":         access.SignedIn,
			"GET /notes/{id}":    access.AnyOf(access.Owner("note"), access.Roles("admin")),
			"POST /edit":         access.Owner("note"),
			"DELETE /notes/{id}": access.Owner("note"),
			"POST /login":        access.Public,
			"POST /logout":       access.SignedIn,
			"GET /admin/users":   access.Roles("admin").On("user"),
			// Huma adds these. They describe the service, without the hidden operations.
			"GET /docs":             access.Public,
			"GET /openapi.json":     access.Public,
			"GET /openapi.yaml":     access.Public,
			"GET /openapi-3.0.json": access.Public,
			"GET /openapi-3.0.yaml": access.Public,
			"GET /schemas/{schema}": access.Public,
		},
		Requests: map[string]attack.Request{
			// No page shows whether a logout worked, so the answer has to.
			"POST /logout":          {Shows: "signed out"},
			"GET /schemas/{schema}": {Params: attack.Params{"schema": "Note.json"}},
			"POST /login":           {Body: attack.JSON(map[string]string{"name": "anna", "password": "correct-horse"})},
			// The number goes into the body, without quotes. So this is no attack.JSON.
			"POST /edit": {Body: attack.Body{ContentType: "application/json", Data: `{"id": {id}, "text": "` + attack.Marker + `"}`}},
		},
		Objects: map[string]attack.Object{
			"note": {Read: "GET /notes/{id}", Missing: attack.Params{"id": "999999"}, New: func(owner, marker string) (attack.Params, error) {
				return attack.Params{"id": strconv.Itoa(a.Store.AddNote(ids[owner], marker))}, nil
			}},
			"user": {Read: "GET /admin/users", ReadAs: "root", New: func(_, marker string) (attack.Params, error) {
				return attack.Params{"id": strconv.Itoa(a.Store.AddUser(marker, "", "user", ""))}, nil
			}},
		},
	}
}

// guard.WithoutRules around an application that has none of these defences itself.
func TestWithoutRules(t *testing.T) {
	sampletest.Guarded(t, "", func(t *testing.T) (http.Handler, attack.Spec) {
		g := defaultGuards()
		g.sameOrigin = func(h http.Handler) http.Handler { return h }
		a := build(g)
		return a.Router, spec(t, a)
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
	huma.Register(a.API, huma.Operation{OperationID: "debug", Method: http.MethodGet, Path: "/debug", Hidden: true},
		func(context.Context, *struct{}) (*answer[string], error) { return &answer[string]{"debug"}, nil })
	attack.Run(t, spec(t, a))
}

// The complete application with one route more, which nobody wrote a rule for.
func TestNewRoute(t *testing.T) {
	sampletest.Faulty(t)
	a := New()
	huma.Register(a.API, huma.Operation{OperationID: "debug", Method: http.MethodGet, Path: "/debug", Hidden: true},
		func(context.Context, *struct{}) (*answer[string], error) { return &answer[string]{"debug"}, nil })
	attack.Run(t, spec(t, a))
}

func TestRed(t *testing.T) {
	sampletest.Red(t, "TestFaulty", "GET /notes/{id}: somebody gets at an object of another user",
		"POST /edit: somebody gets at an object of another user", "DELETE /notes/{id}: somebody gets at an object of another user",
		"GET /notes: a list shows an object of another user", "GET /admin/users: somebody without the required role gets in", "GET /debug")
	sampletest.Red(t, "TestNewRoute", "GET /debug", "gohardenx: 1 broken, 0 inconclusive")
}

// The OpenAPI document does not have the hidden operation. The list of chi does, so a
// missing rule for it is red. TestFaulty and TestNewRoute add another one.
func TestHidden(t *testing.T) {
	a := New()
	document, err := json.Marshal(a.API.OpenAPI())
	if err != nil {
		t.Fatal(err)
	}
	routes, err := chiroute.Routes(a.Router)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(document), "/admin/users") || !slices.Contains(routes, "GET /admin/users") {
		t.Errorf("the document must hide the operation, and the list must have it: %q", routes)
	}
}
