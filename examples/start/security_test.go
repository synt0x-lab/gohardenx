package start

import (
	"net/http"
	"net/url"
	"strconv"
	"testing"

	"github.com/synt0x-lab/gohardenx/attack"
)

func TestSecurity(t *testing.T) {
	a := newApp()
	s := spec(a, guarded(t, a))
	// What each user can do. If somebody changes a rule, the application and this test follow it
	// together, and only this file shows the change.
	s.Snapshot = "testdata/permissions.json"
	attack.Run(t, s)
}

// guarded returns the application with its defences.
func guarded(t *testing.T, a *app) http.Handler {
	t.Helper()
	h, err := a.handler()
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func spec(a *app, h http.Handler) attack.Spec {
	return attack.Spec{
		Target:     attack.Server(newServer(h)),
		Hosts:      hosts,
		Routes:     a.mux.Routes(),
		LoginCheck: "GET /account",
		Actors:     []attack.Actor{actor(a, "anna", "user"), actor(a, "ben", "user"), actor(a, "root", "admin")},
		Rules:      a.rules,
		Requests: map[string]attack.Request{
			// MaxBody is the limit that guard has if nothing else is set.
			"POST /notes/{id}": {Body: attack.Form(url.Values{"text": {attack.Marker}}), MaxBody: 1 << 20},
			"GET /account":     {Shows: "Your account"},
			"GET /admin/users": {Shows: "ben@example.test"},
		},
		Objects: map[string]attack.Object{
			"note": {
				New: func(owner, marker string) (attack.Params, error) {
					return attack.Params{"id": strconv.Itoa(a.addNote(owner, marker))}, nil
				},
				Missing: attack.Params{"id": "999999"},
				Read:    "GET /notes/{id}",
			},
		},
	}
}

func actor(a *app, name, role string) attack.Actor {
	a.addUser(name, role)
	return attack.Actor{
		Name: name,
		Role: role,
		Sees: name + "@example.test",
		Login: func() (attack.Auth, error) {
			session := a.startSession(name)
			return func(r *http.Request) error { r.AddCookie(session); return nil }, nil
		},
	}
}
