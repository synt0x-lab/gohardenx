package notes

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/synt0x-lab/gohardenx/attack"
)

const password = "correct-horse-battery"

func TestSecurity(t *testing.T) {
	a := newTestApp()
	server, err := a.Server(":8080") // the same that a program starts
	if err != nil {
		t.Fatal(err)
	}
	a.served = server.Handler
	s := a.spec(a.served)
	s.Target = attack.Server(server)
	// What each user can do. If somebody changes a rule, the application and this test follow it
	// together, and only this file shows the change.
	s.Snapshot = "testdata/permissions.json"
	attack.Run(t, s)
}

// TestSecurityOverHTTPS attacks a server that runs on this computer. The rules are the same as in
// TestSecurity, which has the snapshot of them and asks for foreign hosts: over a network, the attacks do not
// know that guard answers GET /healthz for every host on purpose.
func TestSecurityOverHTTPS(t *testing.T) {
	a := newTestApp()
	server := httptest.NewTLSServer(a.handler(t))
	defer server.Close()
	s := a.spec(server.Config.Handler)
	s.Target = attack.Loopback(server.URL).WithHost(hosts[0]).WithCertificate(server.Certificate())
	s.Hosts = nil
	attack.Run(t, s)
}

// Each defence, and the routes where an attack notices its loss.
func TestDefences(t *testing.T) {
	one := func(defence string, routes ...string) attack.Proof {
		return attack.Proof{Defence: defence, Routes: routes, Runs: []string{defence}}
	}
	pages := []string{"GET /login", "GET /healthz", "GET /account", "GET /mine", "GET /notes/{id}", "GET /admin/users"}
	attack.ProveRoutes(t, without,
		// What guard does.
		one("headers", pages...),
		one("cache", pages[2:]...),
		one("host", pages[2:]...),
		one("csrf", "POST /notes/{id}"),
		one("body", "POST /login", "POST /password", "POST /notes/{id}"),
		one("sign-in", "GET /account", "GET /mine"),
		one("roles", "GET /admin/users", "DELETE /admin/users/{id}"),
		one("owner", "GET /notes/{id}", "POST /notes/{id}", "DELETE /notes/{id}"),
		// The flags of guard.Cookie. The login has to use it.
		attack.Proof{Defence: "cookie", Routes: []string{"POST /login"}},
		// What the application does itself.
		attack.Proof{Defence: "list", Routes: []string{"GET /mine"}},
		attack.Proof{Unproven: "the answer is the same redirect with and without a login", Routes: []string{"POST /logout"}},
	)
}

// without builds the application, and takes the defence out that off names.
func without(t *testing.T, off string) attack.Spec {
	a, trace := newTestApp(), &attack.Trace{}
	if off == "list" {
		a.listed = func(*note, string) bool { return true }
	}
	h := a.handler(t)
	switch off {
	case "", "list":
	case "cookie":
		h = plainCookies(h)
	default:
		h = attack.Without(t, h, trace, off)
	}
	s := a.spec(h)
	s.Trace = trace
	return s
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

type testApp struct {
	*App
	ids    map[string]int
	served http.Handler
}

func newTestApp() *testApp {
	a := &testApp{App: newApp(1), ids: map[string]int{}} // one round: these passwords protect nothing
	for name, role := range map[string]string{"anna": "user", "ben": "user", "admin": "admin"} {
		a.ids[name] = a.AddUser(name, name+"@example.test", role, password)
	}
	return a
}

// handler returns the complete application, which the logins of the test use too.
func (a *testApp) handler(t *testing.T) http.Handler {
	t.Helper()
	h, err := a.Handler()
	if err != nil {
		t.Fatal(err)
	}
	a.served = h
	return h
}

func (a *testApp) spec(h http.Handler) attack.Spec {
	return attack.Spec{
		Target:     attack.Handler(h),
		Hosts:      hosts,
		Routes:     a.Routes(),
		LoginCheck: "GET /account",
		Actors: []attack.Actor{
			{Name: "anna", Role: "user", Login: a.loginAs("anna"), Sees: "anna@example.test"},
			{Name: "ben", Role: "user", Login: a.loginAs("ben"), Sees: "ben@example.test"},
			{Name: "admin", Role: "admin", Login: a.loginAs("admin"), Sees: "admin@example.test"},
		},
		Rules: a.rules,
		Requests: map[string]attack.Request{
			"GET /healthz": {Shows: "ok"},
			"GET /login":   {Shows: "Sign in"},
			"POST /login":  {Body: attack.Form(url.Values{"name": {"anna"}, "password": {password}}), MaxBody: maxBody},
			"GET /account": {Shows: "Your account"},
			"GET /mine":    {Shows: "Your notes"},
			// The same password again, so that the next login still works.
			"POST /password":   {Body: attack.Form(url.Values{"current": {password}, "new": {password}}), MaxBody: maxBody},
			"POST /notes/{id}": {Body: attack.Form(url.Values{"text": {attack.Marker}}), MaxBody: maxBody},
		},
		Objects: map[string]attack.Object{
			"note": {New: a.newNote, Missing: attack.Params{"id": "999999"}, Read: "GET /notes/{id}"},
			"user": {New: a.newUser, Read: "GET /admin/users", ReadAs: "admin"},
		},
	}
}

// loginAs signs in through the real form on every call. That is cheap only because
// the test hashes passwords in one round. With a real hash, create the session
// directly instead. The request needs a host that the application answers for.
func (a *testApp) loginAs(name string) func() (attack.Auth, error) {
	return func() (attack.Auth, error) {
		form := url.Values{"name": {name}, "password": {password}}
		req := httptest.NewRequest("POST", "http://"+hosts[0]+"/login", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		a.served.ServeHTTP(rec, req)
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
