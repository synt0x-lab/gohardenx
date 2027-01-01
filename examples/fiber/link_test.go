package app

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"strconv"
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/adaptor"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/adapters/fiberroute"
	"github.com/synt0x-lab/gohardenx/attack"
)

// A secret link with the code in its path. Without the defence, a code that cannot be read
// opens every draft.
func TestSecretLinkInPath(t *testing.T) {
	attack.Prove(t, func(t *testing.T, off string) attack.Spec {
		s := attack.Spec{LoginCheck: "GET /account"}
		type draft struct{ text, code string }
		drafts := map[string]*draft{}
		find := func(c fiber.Ctx) *draft {
			d := drafts[c.Params("id")]
			sent, err := hex.DecodeString(c.Params("code"))
			if d == nil || (err != nil && off == "") || (err == nil && hex.EncodeToString(sent) != d.code) {
				return nil
			}
			return d
		}
		m := fiber.New()
		m.Get("/drafts/:id/:code", func(c fiber.Ctx) error {
			d := find(c)
			if d == nil {
				return c.SendStatus(http.StatusNotFound)
			}
			return c.SendString(d.text)
		})
		m.Post("/drafts/:id/:code", func(c fiber.Ctx) error {
			d := find(c)
			if d == nil {
				return c.SendStatus(http.StatusNotFound)
			}
			d.text = string([]byte(c.FormValue("text"))) // fiber uses the memory again
			return c.SendStatus(http.StatusNoContent)
		})
		m.Get("/account", func(c fiber.Ctx) error {
			who := c.Cookies("who")
			if who != "anna" && who != "ben" {
				return c.SendStatus(http.StatusUnauthorized)
			}
			c.Set("Cache-Control", "no-store")
			return c.SendString("signed in as " + who)
		})
		routes, err := fiberroute.Routes(m)
		if err != nil {
			t.Fatal(err)
		}
		s.Target, s.Routes = attack.Handler(adaptor.FiberApp(m)), routes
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
