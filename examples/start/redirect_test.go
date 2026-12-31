package start

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/attack"
	"github.com/synt0x-lab/gohardenx/guard"
)

// A login form that leads back to the page where the user came from. Without guard.LocalPath, a link to the form
// could lead to the website of an attacker.
func TestLoginLeadsBack(t *testing.T) {
	attack.Prove(t, func(t *testing.T, off string) attack.Spec {
		a, localPath := newApp(), guard.LocalPath
		if off == "local-path" {
			localPath = func(next, _ string) string { return next }
		}
		a.mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
			name := r.PostFormValue("name")
			a.mu.Lock()
			_, known := a.users[name]
			a.mu.Unlock()
			if !known || r.PostFormValue("password") != password {
				http.Error(w, "wrong name or password", http.StatusUnauthorized)
				return
			}
			http.SetCookie(w, a.startSession(name))
			http.Redirect(w, r, localPath(r.PostFormValue("next"), "/account"), http.StatusSeeOther)
		})
		s := spec(a, nil)
		s.Rules["POST /login"] = access.Public
		s.Requests["POST /login"] = attack.Request{
			Body: attack.Form(url.Values{"name": {"anna"}, "password": {password}, "next": {"/account"}}),
		}
		s.Target = attack.Handler(guarded(t, a))
		return s
	}, "local-path")
}
