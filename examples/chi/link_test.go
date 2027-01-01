package app

import (
	"crypto/rand"
	"encoding/hex"
	"io"
	"net/http"
	"strconv"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/adapters/chiroute"
	"github.com/synt0x-lab/gohardenx/attack"
)

// A secret link with the code in its path. Without the defence, a code that cannot be read
// opens every draft.
func TestSecretLinkInPath(t *testing.T) {
	attack.Prove(t, func(t *testing.T, off string) attack.Spec {
		s := attack.Spec{LoginCheck: "GET /account"}
		type draft struct{ text, code string }
		drafts := map[string]*draft{}
		find := func(w http.ResponseWriter, r *http.Request) *draft {
			d := drafts[chi.URLParam(r, "id")]
			sent, err := hex.DecodeString(chi.URLParam(r, "code"))
			if d == nil || (err != nil && off == "") || (err == nil && hex.EncodeToString(sent) != d.code) {
				http.NotFound(w, r)
				return nil
			}
			return d
		}
		m := chi.NewRouter()
		m.Get("/drafts/{id}/{code}", func(w http.ResponseWriter, r *http.Request) {
			if d := find(w, r); d != nil {
				_, _ = io.WriteString(w, d.text)
			}
		})
		m.Post("/drafts/{id}/{code}", func(w http.ResponseWriter, r *http.Request) {
			if d := find(w, r); d != nil {
				d.text = r.FormValue("text")
			}
		})
		m.Get("/account", func(w http.ResponseWriter, r *http.Request) {
			if c, err := r.Cookie("who"); err == nil && (c.Value == "anna" || c.Value == "ben") {
				w.Header().Set("Cache-Control", "no-store")
				_, _ = io.WriteString(w, "signed in as "+c.Value)
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		})
		routes, err := chiroute.Routes(m)
		if err != nil {
			t.Fatal(err)
		}
		s.Target, s.Routes = attack.Handler(m), routes
		s.Actors = []attack.Actor{{Name: "anna", Sees: "signed in as anna", Login: func() (attack.Auth, error) {
			return func(r *http.Request) error { r.AddCookie(&http.Cookie{Name: "who", Value: "anna"}); return nil }, nil
		}}, {Name: "ben", Sees: "signed in as ben", Login: func() (attack.Auth, error) {
			return func(r *http.Request) error { r.AddCookie(&http.Cookie{Name: "who", Value: "ben"}); return nil }, nil
		}}}
		s.NotChecked = []attack.NotChecked{{Check: attack.Cookies, Reason: "this application is only about links"}, {Check: attack.Headers, Reason: "the same"}}
		link := access.Link("draft", "code")
		s.Rules = access.Rules{"GET /account": access.SignedIn, "GET /drafts/{id}/{code}": link, "POST /drafts/{id}/{code}": link}
		s.Requests = map[string]attack.Request{"POST /drafts/{id}/{code}": {Body: attack.Body{ContentType: "application/x-www-form-urlencoded", Data: "text=" + attack.Marker}}}
		s.Objects = map[string]attack.Object{"draft": {
			New: func(_, marker string) (attack.Params, error) {
				b := make([]byte, 32)
				_, _ = rand.Read(b)
				id := strconv.Itoa(len(drafts) + 1)
				drafts[id] = &draft{marker, hex.EncodeToString(b)}
				return attack.Params{"id": id, "code": drafts[id].code}, nil
			},
			Missing: attack.Params{"id": "999999"},
			Read:    "GET /drafts/{id}/{code}",
		}}
		return s
	}, "code-check")
}
