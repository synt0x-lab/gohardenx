package start

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/attack"
)

const password = "correct-horse-battery" // of every user of the test

// The application with a login form and a logout. Without one of its defences, an attack on logins succeeds.
func TestLogins(t *testing.T) {
	attack.Prove(t, func(t *testing.T, off string) attack.Spec {
		a := newApp()
		a.mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
			name := r.PostFormValue("name")
			a.mu.Lock()
			_, known := a.users[name]
			a.mu.Unlock()
			switch {
			case !known && off == "same-answer":
				http.Error(w, "nobody has this name", http.StatusUnauthorized)
				return
			case !known || r.PostFormValue("password") != password:
				http.Error(w, "wrong name or password", http.StatusUnauthorized)
				return
			}
			c := a.startSession(name)
			if old, err := r.Cookie("session"); err == nil && off == "new-session" {
				a.mu.Lock()
				c.Value, a.sessions[old.Value] = old.Value, a.sessions[c.Value]
				a.mu.Unlock()
			}
			http.SetCookie(w, c)
			page(w, "signed in")
		})
		a.mux.HandleFunc("POST /logout", func(w http.ResponseWriter, r *http.Request) {
			if c, err := r.Cookie("session"); err == nil && off != "logout" {
				a.mu.Lock()
				delete(a.sessions, c.Value)
				a.mu.Unlock()
			}
			page(w, "signed out")
		})
		disable := func(name string) {
			a.mu.Lock()
			defer a.mu.Unlock()
			if off != "disable" {
				delete(a.users, name)
			}
		}
		s := spec(a, nil)
		s.Rules["POST /login"], s.Rules["POST /logout"] = access.Public, access.SignedIn
		s.Requests["POST /login"] = attack.Request{
			Body: attack.Form(url.Values{"name": {"anna"}, "password": {password}}),
			// Does the answer tell whether an account exists?
			AccountIn: "name", PasswordIn: "password",
		}
		s.Sessions = []attack.Session{{
			SignIn: "POST /login",
			Logout: "POST /logout",
			// The attack on Disable needs a user that no other attack uses.
			NewUser: func(name string) (attack.Actor, error) { return actor(a, name, "user"), nil },
			Disable: func(name string) error { disable(name); return nil },
		}}
		s.Target = attack.Handler(guarded(t, a))
		return s
	}, "same-answer", "new-session", "logout", "disable")
}
