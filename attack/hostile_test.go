package attack

import (
	"fmt"
	"net/http"
	"os/exec"
	"strings"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
)

// Whatever an application answers, the report does not repeat it: no secret for a public
// log, and no control characters for a terminal.
func TestHostileAnswers(t *testing.T) {
	const secret = "TOP-SECRET-4711"
	hostile := "\x1b[2J\x1b]0;owned\x07\r\nBROKEN  GHX-ACCESS-01  forged line " + secret + " \u202e"
	for _, status := range []int{200, 204, 302, 401, 403, 404, 409, 418, 500} {
		for _, body := range []string{"", hostile, strings.Repeat(hostile, 1_000)} {
			ids := 0
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header()["X-Bad"] = []string{hostile}
				w.Header().Set("Location", "/"+secret+"?\x1b[2J")
				w.Header().Set("Content-Type", "text/html; "+secret)
				w.Header().Add("Set-Cookie", "session="+secret)
				w.Header().Add("Set-Cookie", secret+"=x")
				if r.URL.Path == "/me" { // so the logins work
					if c, err := r.Cookie("session"); err == nil {
						_, _ = fmt.Fprint(w, "I am ", c.Value, body)
						return
					}
				}
				w.WriteHeader(status)
				_, _ = fmt.Fprint(w, body)
			})
			actor := func(name string) Actor {
				return Actor{Name: name, Role: "user", Sees: "I am " + name, Login: func() (Auth, error) {
					return func(r *http.Request) error { r.AddCookie(&http.Cookie{Name: "session", Value: name}); return nil }, nil
				}}
			}
			r := check(Spec{
				Target: Handler(h), LoginCheck: "GET /me", Actors: []Actor{actor("anna"), actor("ben")},
				Routes: []string{"GET /me", "GET /list", "GET /n/{id}", "POST /n/{id}", "DELETE /n/{id}", "GET /new"},
				Rules: access.Rules{
					"GET /me": access.SignedIn, "GET /list": access.Roles("admin"), "GET /n/{id}": access.Owner("n"),
					"POST /n/{id}": access.Owner("n"), "DELETE /n/{id}": access.Nobody,
				},
				Objects: map[string]Object{"n": {Read: "GET /n/{id}", Missing: Params{"id": "0"}, New: func(string, string) (Params, error) {
					ids++
					return Params{"id": fmt.Sprint(ids)}, nil
				}}},
			})
			text := r.String()
			if r.green() || strings.Contains(text, secret) || strings.Contains(text, "forged") ||
				strings.ContainsFunc(text, func(c rune) bool { return c < ' ' && c != '\n' && c != '\t' || c == '\u202e' }) || len(text) > 20_000 {
				t.Errorf("status %d, %d bytes: a bad report of %d bytes:\n%.3000q", status, len(body), len(text), text)
			}
		}
	}
}

func TestOnlyInTests(t *testing.T) {
	out, err := exec.Command("go", "run", "./testdata/realprogram").CombinedOutput()
	if err == nil || !strings.Contains(string(out), "panic: attack: only available in a test binary") {
		t.Errorf("got %v\n%s", err, out)
	}
}
