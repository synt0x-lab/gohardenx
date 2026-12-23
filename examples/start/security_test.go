package start

import (
	"net/http"
	"net/url"
	"strconv"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/attack"
)

func TestSecurity(t *testing.T) { attack.Run(t, spec(newApp())) }

func spec(a *app) attack.Spec {
	return attack.Spec{
		Target:     attack.Handler(a),
		Routes:     a.mux.Routes(),
		LoginCheck: "GET /account",
		Actors:     []attack.Actor{actor(a, "anna", "user"), actor(a, "ben", "user"), actor(a, "root", "admin")},
		Rules: access.Rules{
			"GET /account":     access.SignedIn,
			"GET /notes/{id}":  access.Owner("note"),
			"POST /notes/{id}": access.Owner("note"),
			"GET /admin/users": access.Roles("admin"),
		},
		Requests: map[string]attack.Request{
			"POST /notes/{id}": {Body: attack.Form(url.Values{"text": {attack.Marker}})},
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
