package app

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/adaptor"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/adapters/fiberroute"
	"github.com/synt0x-lab/gohardenx/attack"
	"github.com/synt0x-lab/gohardenx/examples/internal/sampletest"
	"github.com/synt0x-lab/gohardenx/examples/internal/store"
	"github.com/synt0x-lab/gohardenx/guard"
)

func TestSecurity(t *testing.T) { attack.Run(t, newSpec(t, "")) }

func TestDefences(t *testing.T) {
	attack.Prove(t, newSpec, "owner-check", "admin-only", "csrf-token")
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
	case "csrf-token":
		// Pages still show a token, but nothing checks it.
		g.csrf.Next = func(c fiber.Ctx) bool { return c.Method() != fiber.MethodGet }
	default:
		t.Fatalf("unknown defence %q", off)
	}
	return spec(t, build(g))
}

func spec(t *testing.T, a *App) attack.Spec {
	routes, err := fiberroute.Routes(a.Fiber)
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
	token := attack.Token{From: "GET /account", Field: "csrf", FromFor: map[string]string{attack.Anonymous: "GET /login"}}
	return attack.Spec{
		Target:     attack.Handler(adaptor.FiberApp(a.Fiber)),
		Routes:     routes,
		LoginCheck: "GET /account",
		Actors:     []attack.Actor{actor("anna", "user", "correct-horse"), actor("ben", "user", ""), actor("root", "admin", "")},
		Rules: access.Rules{
			"GET /account":       access.SignedIn,
			"GET /notes":         access.SignedIn,
			"GET /notes/{id}":    access.AnyOf(access.Owner("note"), access.Roles("admin")),
			"POST /notes/{id}":   access.Owner("note"),
			"DELETE /notes/{id}": access.Owner("note"),
			"GET /login":         access.Public,
			"POST /login":        access.Public,
			"POST /logout":       access.SignedIn,
			"GET /admin/users":   access.Roles("admin").On("user"),
		},
		Requests: map[string]attack.Request{
			"POST /login":        {Token: attack.Token{From: "GET /login", Field: "csrf"}, Body: attack.Form(url.Values{"name": {"anna"}, "password": {"correct-horse"}})},
			"POST /logout":       {Token: token},
			"POST /notes/{id}":   {Token: token, Body: attack.Form(url.Values{"text": {attack.Marker}})},
			"DELETE /notes/{id}": {Token: token},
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
//
// The guard works only with a server of net/http. app.Listen starts another one, where nothing is in
// front of the application.
func TestWithoutRules(t *testing.T) {
	sampletest.Guarded(t, "", func(t *testing.T) (http.Handler, attack.Spec) {
		g := defaultGuards()
		g.csrf.Next = func(c fiber.Ctx) bool { return c.Method() != fiber.MethodGet }
		a := build(g)
		return adaptor.FiberApp(a.Fiber), spec(t, a)
	})
}

// The adaptor adds the headers of the application to those of the guard, so its own policy cannot allow
// more than that of the guard. Off is the way out.
func TestBothHeaders(t *testing.T) {
	headers := func(b guard.Basics) http.Header {
		h, err := guard.WithoutRules(adaptor.FiberApp(New().Fiber), b)
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/login", nil))
		return rec.Header()
	}
	const own = "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
	if got := headers(guard.Basics{CSP: "default-src 'self'"})["Content-Security-Policy"]; !slices.Equal(got, []string{"default-src 'self'", own}) {
		t.Errorf("got %q", got)
	}
	off := guard.Basics{Off: []guard.Off{{Defence: "headers", Route: "GET /login", Reason: "the application sets its own"}}}
	if got := headers(off)["Content-Security-Policy"]; !slices.Equal(got, []string{own}) {
		t.Errorf("with Off: got %q", got)
	}
}

// A body without a length is too large only while the adaptor reads it. The adaptor answers 500 then.
func TestLargeBody(t *testing.T) {
	h, err := guard.WithoutRules(adaptor.FiberApp(New().Fiber), guard.Basics{MaxBody: 1000})
	if err != nil {
		t.Fatal(err)
	}
	for length, want := range map[int64]int{5000: http.StatusRequestEntityTooLarge, -1: http.StatusInternalServerError} {
		r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(strings.Repeat("a", 5000)))
		r.ContentLength = length
		rec := httptest.NewRecorder()
		if h.ServeHTTP(rec, r); rec.Code != want {
			t.Errorf("length %d: %d, want %d", length, rec.Code, want)
		}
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
	a.Fiber.Get("/debug", func(c fiber.Ctx) error { return c.SendString("debug") })
	attack.Run(t, spec(t, a))
}

// The complete application with one route more, which nobody wrote a rule for.
func TestNewRoute(t *testing.T) {
	sampletest.Faulty(t)
	a := New()
	a.Fiber.Get("/debug", func(c fiber.Ctx) error { return c.SendString("debug") })
	attack.Run(t, spec(t, a))
}

func TestRed(t *testing.T) {
	sampletest.Red(t, "TestFaulty", "GET /notes/{id}: somebody gets at an object of another user",
		"POST /notes/{id}: somebody gets at an object of another user", "DELETE /notes/{id}: somebody gets at an object of another user",
		"GET /notes: a list shows an object of another user", "GET /admin/users: somebody without the required role gets in", "GET /debug")
	sampletest.Red(t, "TestNewRoute", "GET /debug", "gohardenx: 1 broken, 0 inconclusive")
}

// Fiber uses the memory of a request again. Text that was kept without a copy would turn
// into a piece of a later request, such as a password. gohardenx does not look for that.
func TestKeptText(t *testing.T) {
	g := defaultGuards()
	g.csrf.Next = func(fiber.Ctx) bool { return true }
	a := build(g)
	owner := a.Store.AddUser("anna", "", "user", "")
	id := a.Store.AddNote(owner, "before")
	h := adaptor.FiberApp(a.Fiber)
	post := func(path string, form url.Values) {
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(&http.Cookie{Name: "session", Value: a.Store.StartSession(owner)})
		h(httptest.NewRecorder(), r)
	}
	text := strings.Repeat("a", 60) // longer than the next body, which then fits in the same memory
	post("/notes/"+strconv.Itoa(id), url.Values{"text": {text}})
	post("/login", url.Values{"name": {strings.Repeat("z", 30)}, "password": {"secret"}})
	if n, _ := a.Store.Note(id); n.Text != text {
		t.Errorf("the note has become %q", n.Text)
	}
}
