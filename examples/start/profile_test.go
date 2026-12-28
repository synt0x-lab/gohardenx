package start

import (
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/attack"
	"github.com/synt0x-lab/gohardenx/guard"
)

// The application with a page where users change their own profile. The two parameters are its defences.
func withProfile(t *testing.T, maySet func(field string) bool, limit func(http.ResponseWriter, *http.Request)) attack.Spec {
	t.Helper()
	a, shown := newApp(), map[string]string{}
	a.mux.HandleFunc("GET /profile", func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		defer a.mu.Unlock()
		u := a.users[guard.UserOf(r).ID]
		page(w, shown[u.name]+", Role: "+u.role)
	})
	a.mux.HandleFunc("POST /profile", func(w http.ResponseWriter, r *http.Request) {
		limit(w, r)
		body, err := io.ReadAll(r.Body)
		form, wrong := url.ParseQuery(string(body))
		if err != nil || wrong != nil {
			http.Error(w, "not a form that is short enough", http.StatusBadRequest)
			return
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		u := a.users[guard.UserOf(r).ID]
		for field := range form {
			switch {
			case !maySet(field):
			case field == "name":
				shown[u.name] = form.Get(field)
			case field == "role":
				u.role = form.Get(field)
			}
		}
		a.users[u.name] = u
		page(w, "saved")
	})
	s := spec(a, nil)
	s.Rules["GET /profile"], s.Rules["POST /profile"] = access.SignedIn, access.SignedIn
	s.Requests["POST /profile"] = attack.Request{
		Body: attack.Form(url.Values{"name": {attack.Marker}}),
		// Users must not make themselves administrators.
		Extra: []attack.Extra{{Field: "role", Value: "admin", Read: "GET /profile", Shows: "Role: admin"}},
		// More than any form of this page has, in bytes.
		MaxBody: 64 << 10,
	}
	s.Target = attack.Handler(guarded(t, a))
	return s
}

// The fields in Extra are really tried: none is on the list of those that prove little.
func TestProfileIsJudged(t *testing.T) {
	out, err := exec.Command(os.Args[0], "-test.run=^TestProfile$", "-test.v").CombinedOutput() // #nosec G204
	_, untried, ok := strings.Cut(trim(string(out)), "Name one in Request.Extra:")
	untried, _, _ = strings.Cut(untried, "\n\n")
	if err != nil || !ok || strings.Contains(untried, "/profile") || strings.Contains(string(out), "Set Request.MaxBody:") ||
		strings.Contains(string(out), "A field in Extra had no effect") {
		t.Errorf("%v:\n%s", err, out)
	}
}

// The README shows how to name a field and a limit. Without either defence, an attack succeeds.
func TestProfile(t *testing.T) {
	attack.Prove(t, func(t *testing.T, off string) attack.Spec {
		maySet := func(field string) bool { return field == "name" }
		limit := func(w http.ResponseWriter, r *http.Request) { r.Body = http.MaxBytesReader(w, r.Body, 32<<10) }
		switch off {
		case "":
		case "allowed-fields":
			maySet = func(string) bool { return true }
		case "body-limit":
			limit = func(http.ResponseWriter, *http.Request) {}
		default:
			t.Fatalf("unknown defence %q", off)
		}
		return withProfile(t, maySet, limit)
	}, "allowed-fields", "body-limit")
}
