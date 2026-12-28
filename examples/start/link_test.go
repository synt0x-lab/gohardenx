package start

import (
	"crypto/rand"
	"net/http"
	"strconv"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/attack"
	"github.com/synt0x-lab/gohardenx/guard"
)

// Notes that are still a draft. Whoever knows the code of one may read it without a login. Without
// the defence, any code opens it.
func TestSecretLink(t *testing.T) {
	attack.Prove(t, func(t *testing.T, off string) attack.Spec {
		a := newApp()
		codes := map[int]string{}
		a.mux.HandleFunc("GET /drafts/{id}", func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query()
			if !q.Has("code") {
				if owns, _ := a.ownsNote(r.Context(), guard.UserOf(r), map[string]string{"id": r.PathValue("id")}); !owns {
					http.NotFound(w, r)
					return
				}
				a.readNote(w, r)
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
		s := spec(a, nil)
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
		c := a.config()
		// guard cannot know the codes. With this, the handler checks the whole rule, also the owner.
		c.Basics.Off = []guard.Off{{Defence: "link", Route: "GET /drafts/{id}", Reason: "the handler checks the code and the owner"}}
		h, err := guard.WithRules(&a.mux, c)
		if err != nil {
			t.Fatal(err)
		}
		s.Target = attack.Handler(h)
		return s
	}, "code-check")
}
