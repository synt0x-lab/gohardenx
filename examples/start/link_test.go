package start

import (
	"crypto/rand"
	"net/http"
	"strconv"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/attack"
)

// Notes that are still a draft. Whoever knows the code of one may read it without a login. Without
// the defence, any code opens it.
func TestSecretLink(t *testing.T) {
	attack.Prove(t, func(_ *testing.T, off string) attack.Spec {
		a := newApp()
		codes := map[int]string{}
		owned := a.signedIn(a.readNote)
		a.mux.HandleFunc("GET /drafts/{id}", func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query()
			if !q.Has("code") {
				owned(w, r)
				return
			}
			a.mu.Lock()
			defer a.mu.Unlock()
			id, _ := strconv.Atoi(r.PathValue("id"))
			n, ok := a.notes[id]
			if !ok || q.Get("code") != codes[id] && off == "" {
				http.NotFound(w, r)
				return
			}
			page(w, n.text)
		})
		s := spec(a)
		s.Rules["GET /drafts/{id}"] = access.AnyOf(access.Owner("draft"), access.Link("draft", "code"))
		s.Requests["GET /drafts/{id}"] = attack.Request{Query: map[string]string{"code": "{code}"}}
		s.Objects["draft"] = attack.Object{
			New: func(owner, marker string) (attack.Params, error) {
				id, code := a.addNote(owner, marker), rand.Text()
				a.mu.Lock()
				defer a.mu.Unlock()
				codes[id] = code
				return attack.Params{"id": strconv.Itoa(id), "code": code}, nil
			},
			Missing: attack.Params{"id": "999999"},
		}
		return s
	}, "code-check")
}
