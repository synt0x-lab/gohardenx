package handmade

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/attack"
)

const password = "correct-horse-battery"

func TestSecurity(t *testing.T) { attack.Run(t, newSpec(t, "")) }

func TestDefences(t *testing.T) {
	attack.Prove(t, newSpec, "owner-check", "admin-only", "headers", "same-origin", "cookie-flags")
}

// TestSecurityOverHTTPS attacks a server that runs on this computer.
func TestSecurityOverHTTPS(t *testing.T) {
	a := newTestApp(defaultGuards())
	server := httptest.NewTLSServer(a.Handler())
	defer server.Close()
	s := a.spec()
	s.Target = attack.Loopback(server.URL).WithHost("notes.example.test").WithCertificate(server.Certificate())
	attack.Run(t, s)
}

// newSpec builds the application without the defence called off. The code that
// removes a defence exists only here, in a test file.
func newSpec(t *testing.T, off string) attack.Spec {
	g := defaultGuards()
	switch off {
	case "":
	case "owner-check":
		g.ownsNote = func(*user, *note) bool { return true }
	case "admin-only":
		g.isAdmin = func(*user) bool { return true }
	case "headers":
		g.headers = func(http.Header) {}
	case "same-origin":
		g.sameOrigin = func(h http.Handler) http.Handler { return h }
	case "cookie-flags":
		g.flags = func(*http.Cookie) {}
	default:
		t.Fatalf("unknown defence %q", off)
	}
	return newTestApp(g).spec()
}

type testApp struct {
	*App
	ids map[string]int
}

func newTestApp(g guards) *testApp {
	a := &testApp{App: newApp(g, 1), ids: map[string]int{}} // one round: these passwords protect nothing
	for name, role := range map[string]string{"anna": "user", "ben": "user", "admin": "admin"} {
		a.ids[name] = a.AddUser(name, name+"@example.test", role, password)
	}
	return a
}

func (a *testApp) spec() attack.Spec {
	return attack.Spec{
		Target:     attack.Handler(a.Handler()),
		Routes:     a.Routes(),
		LoginCheck: "GET /account",
		Actors: []attack.Actor{
			{Name: "anna", Role: "user", Login: a.loginAs("anna"), Sees: "anna@example.test"},
			{Name: "ben", Role: "user", Login: a.loginAs("ben"), Sees: "ben@example.test"},
			{Name: "admin", Role: "admin", Login: a.loginAs("admin"), Sees: "admin@example.test"},
		},
		Rules: access.Rules{
			"GET /login":               access.Public,
			"POST /login":              access.Public,
			"POST /logout":             access.SignedIn,
			"GET /account":             access.SignedIn,
			"POST /password":           access.SignedIn,
			"GET /mine":                access.SignedIn,
			"GET /notes/{id}":          access.AnyOf(access.Owner("note"), access.Roles("admin")),
			"POST /notes/{id}":         access.Owner("note"),
			"DELETE /notes/{id}":       access.Owner("note"),
			"GET /admin/users":         access.Roles("admin").On("user"),
			"DELETE /admin/users/{id}": access.Roles("admin").On("user"),
		},
		Requests: map[string]attack.Request{
			"POST /login": {Body: attack.Form(url.Values{"name": {"anna"}, "password": {password}})},
			// The same password again, so that the next login still works.
			"POST /password":   {Body: attack.Form(url.Values{"current": {password}, "new": {password}})},
			"POST /notes/{id}": {Body: attack.Form(url.Values{"text": {attack.Marker}})},
		},
		Objects: map[string]attack.Object{
			"note": {New: a.newNote, Missing: attack.Params{"id": "999999"}, Read: "GET /notes/{id}"},
			"user": {New: a.newUser, Read: "GET /admin/users", ReadAs: "admin"},
		},
	}
}

// loginAs signs in through the real form on every call. That is cheap only because
// the test hashes passwords in one round. With a real hash, create the session
// directly instead.
func (a *testApp) loginAs(name string) func() (attack.Auth, error) {
	return func() (attack.Auth, error) {
		form := url.Values{"name": {name}, "password": {password}}
		req := httptest.NewRequest("POST", "/login", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		a.Handler().ServeHTTP(rec, req)
		cookies := rec.Result().Cookies()
		if len(cookies) != 1 {
			return nil, errors.New("no session cookie")
		}
		return func(r *http.Request) error { r.AddCookie(cookies[0]); return nil }, nil
	}
}

func (a *testApp) newNote(owner, marker string) (attack.Params, error) {
	id, ok := a.ids[owner]
	if !ok {
		return nil, fmt.Errorf("unknown owner %q", owner)
	}
	return attack.Params{"id": strconv.Itoa(a.AddNote(id, marker))}, nil
}

func (a *testApp) newUser(_, marker string) (attack.Params, error) {
	return attack.Params{"id": strconv.Itoa(a.AddUser(marker, marker+"@example.test", "user", password))}, nil
}
