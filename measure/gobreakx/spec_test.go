//go:build measure

package gobreakx

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	encoding "encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/attack"
)

const password = "breakpoint-demo" // of every demo account

// A role of an organization belongs to a member and not to a user. Here each user has the
// same role in every organization that is created for them, so it can be a role of the
// actor.
var (
	members    = []string{"owner", "organizer", "speaker"}
	organizers = []string{"owner", "organizer"}
)

// rules say who may use a route. They follow the table of policies in the application.
func rules() access.Rules {
	member := func(object string, roles ...string) access.Rule { return access.Owner(object).WithRole(roles...) }
	admin := access.Roles("platform administrator")
	return access.Rules{
		"GET /healthz":                          access.Public,
		"GET /":                                 access.Public,
		"GET /api/":                             access.Nobody, // it answers what no other route matches
		"GET /e/style.css":                      access.Public,
		"GET /e/{org}/{slug}":                   access.Public.On("published event"),
		"GET /api/v1/events":                    access.Public,
		"GET /api/v1/events/{eventId}/speakers": access.Public,
		"POST /api/v1/session":                  access.Public,
		"DELETE /api/v1/session":                access.Public,
		"POST /api/v1/password-reset":           access.Public,
		"POST /api/v1/password-reset/confirm":   access.Public.On("reset link"),
		"POST /api/v1/payments/notify":          access.Roles("payment provider").On("unpaid ticket"),

		"GET /api/v1/me":                        access.SignedIn,
		"PATCH /api/v1/me":                      access.SignedIn,
		"GET /api/v1/me/bio":                    access.SignedIn,
		"PUT /api/v1/me/bio":                    access.SignedIn,
		"POST /api/v1/tokens":                   access.SignedIn,
		"POST /api/v1/events/{eventId}/tickets": access.SignedIn,
		"GET /api/v1/tickets":                   access.SignedIn,

		"GET /api/v1/tickets/{ticketId}":               access.Owner("ticket"),
		"DELETE /api/v1/tickets/{ticketId}":            access.Owner("ticket"),
		"GET /api/v1/tickets/{ticketId}/checkin-token": access.Owner("ticket"),
		"GET /t/{ticketId}/cancel":                     access.SignedIn.On("ticket"), // it only opens the list, with a question

		"PATCH /api/v1/orgs/{org}":                      member("organization", "owner"),
		"GET /api/v1/orgs/{org}/members":                member("organization", organizers...),
		"POST /api/v1/orgs/{org}/members":               member("organization", "owner"),
		"POST /api/v1/orgs/{org}/reports":               member("organization", organizers...),
		"GET /api/v1/orgs/{org}/reports/latest":         member("organization", organizers...),
		"GET /api/v1/orgs/{org}/webhooks":               member("organization", organizers...),
		"POST /api/v1/orgs/{org}/webhooks":              member("organization", organizers...),
		"POST /api/v1/orgs/{org}/checkin":               member("sold ticket", organizers...),
		"POST /api/v1/orgs/{org}/events":                member("organization", organizers...),
		"POST /api/v1/orgs/{org}/events/import":         member("organization", organizers...),
		"POST /api/v1/orgs/{org}/events/import-partner": member("organization", organizers...),
		"POST /api/v1/orgs/{org}/events/bulk":           member("organization", organizers...),
		"PUT /api/v1/orgs/{org}/backup":                 member("organization", "owner"),

		"GET /api/v1/orgs/{org}/backup":                                      member("event", "owner"),
		"GET /api/v1/orgs/{org}/events":                                      member("event", members...),
		"GET /api/v1/orgs/{org}/events/{eventId}":                            member("event", members...),
		"PUT /api/v1/orgs/{org}/events/{eventId}":                            member("event", organizers...),
		"GET /api/v1/orgs/{org}/events/{eventId}/preview-link":               member("event", organizers...),
		"GET /api/v1/orgs/{org}/events/{eventId}/attendees":                  member("event", organizers...),
		"GET /api/v1/orgs/{org}/events/{eventId}/confirmation-mail":          member("event", organizers...),
		"PUT /api/v1/orgs/{org}/events/{eventId}/confirmation-mail":          member("event", organizers...),
		"POST /api/v1/orgs/{org}/events/{eventId}/confirmation-mail/preview": member("event", organizers...),
		"POST /api/v1/orgs/{org}/events/{eventId}/slides":                    member("event", members...),
		"GET /api/v1/orgs/{org}/events/{eventId}/slides":                     member("slide", members...),
		"GET /api/v1/orgs/{org}/events/{eventId}/slides/{name}":              member("slide", members...),

		"GET /api/v1/admin/users":            admin,
		"PATCH /api/v1/admin/users/{userId}": admin.On("account").Param("userId", "account", "userId"),
		"GET /api/v1/admin/backup":           admin,
		"PUT /api/v1/admin/backup":           admin,
		"GET /api/v1/admin/audit":            admin,
	}
}

// newSpecs describes the application. It is the same for both images. The page of an event is public,
// and that of a draft needs a code. One route has one rule, so drafts has a Spec of its own. So has the
// attack with foreign hosts, and so have those that are new in v0.9, so that the numbers of the others can be
// compared with those before.
func newSpecs(t *testing.T, env *environment, routes []string) (main, drafts, hosts, races, log attack.Spec) {
	t.Helper()
	db := env.db
	roleOf := map[string]string{}
	actor := func(name, email, role string) attack.Actor {
		roleOf[name] = role
		return attack.Actor{Name: name, Role: role, Sees: email, Login: func() (attack.Auth, error) {
			cookie, err := signIn(db, email)
			if err != nil {
				return nil, err
			}
			return func(r *http.Request) error { r.AddCookie(cookie); return nil }, nil
		}}
	}
	setUp(t, db)
	// The provider signs what it sends, and has no account. LoginCheck needs one.
	provider := actor("payment provider", "provider@example.org", "payment provider")
	login := provider.Login
	provider.Login = func() (attack.Auth, error) {
		auth, err := login()
		if err != nil {
			return nil, err
		}
		return func(r *http.Request) error {
			if r.URL.Path == "/api/v1/payments/notify" && r.Body != nil {
				b, err := io.ReadAll(r.Body)
				if err != nil {
					return err
				}
				r.Body = io.NopCloser(bytes.NewReader(b))
				m := hmac.New(sha256.New, []byte(paymentSecret))
				m.Write(b)
				r.Header.Set("X-Signature", hex.EncodeToString(m.Sum(nil)))
			}
			return auth(r)
		}, nil
	}

	owners := []string{"olivia", "alice", "sam", "carol"}
	organization := func(owner, name string) (id, slug string, err error) {
		slug = "o-" + random()
		if id, err = db.insert("INSERT INTO orgs (slug, name) VALUES (%s, %s)", quote(slug), quote(name)); err != nil {
			return
		}
		_, err = db.exec("INSERT INTO memberships (org_id, user_id, role) SELECT %s, id, %s FROM users WHERE email = %s", id, quote(roleOf[owner]), quote(owner+"@example.org"))
		return
	}
	event := func(owner, title string, published int) (org, slug, id string, err error) {
		orgID, org, err := organization(owner, "An organization")
		if err != nil {
			return "", "", "", err
		}
		slug = "e-" + random()
		id, err = db.insert("INSERT INTO events (org_id, slug, title, summary, venue, starts_at, published) VALUES (%s, %s, %s, 'x', 'Hall', NOW() + INTERVAL 9 DAY, %d)", orgID, quote(slug), quote(title), published)
		return org, slug, id, err
	}
	emailOf := func(owner string) string {
		if owner == provider.Name {
			return provider.Sees
		}
		return owner + "@example.org"
	}
	ticket := func(eventID, email, holder, status string, cents int) (string, error) {
		return db.insert("INSERT INTO tickets (reference, event_id, user_id, holder_name, price_cents, status, created_at) SELECT 'BP-MEASUR', %s, id, %s, %d, %s, NOW() FROM users WHERE email = %s",
			eventID, quote(holder), cents, quote(status), quote(email))
	}
	missing := attack.Params{"org": "no-such-org", "eventId": "99999999", "ticketId": "99999999", "userId": "99999999", "slug": "no-such-event", "name": "no-such-slide.md"}
	seedEvent := one(t, db, "SELECT id FROM events WHERE slug = 'go-fuzzing'")
	const newEvent = `{"slug":"` + attack.Marker + `","title":"New","summary":"x","venue":"Hall","startsAt":"2027-05-01T18:00:00Z","published":false,"capacity":10,"priceCents":0}`
	upload := func(name, text string) attack.Body {
		var b bytes.Buffer
		w := multipart.NewWriter(&b)
		_ = w.SetBoundary("measure-boundary-0123456789")
		_ = w.WriteField("name", name)
		f, _ := w.CreateFormFile("file", "deck.md")
		_, _ = io.WriteString(f, text)
		_ = w.Close()
		return attack.Body{ContentType: w.FormDataContentType(), Data: b.String()}
	}
	json := func(s string) attack.Body { return attack.Body{ContentType: "application/json", Data: s} }

	main = attack.Spec{
		Target:     attack.Loopback(env.proxy.URL).WithCertificate(env.proxy.Certificate()).WithHost(publicHost),
		Routes:     routes,
		LoginCheck: "GET /api/v1/me",
		Actors: []attack.Actor{
			actor("olivia", "olivia@example.org", "owner"), actor("alice", "alice@example.org", "organizer"), actor("sam", "sam@example.org", "speaker"),
			actor("carol", "carol@example.org", "owner"), actor("bob", "bob@example.org", "attendee"), actor("ada", "ada@example.org", "platform administrator"),
			provider,
		},
		Rules: rules(),
		Objects: map[string]attack.Object{
			"ticket": {Missing: missing, Read: "GET /api/v1/tickets/{ticketId}", New: func(owner, marker string) (attack.Params, error) {
				id, err := ticket(seedEvent, emailOf(owner), marker, "paid", 0)
				return attack.Params{"ticketId": id}, err
			}},
			"unpaid ticket": {Missing: missing, Read: "GET /api/v1/tickets/{ticketId}", New: func(owner, marker string) (attack.Params, error) {
				id, err := ticket(seedEvent, emailOf(owner), marker, "pending", 4900)
				return attack.Params{"ticketId": id}, err
			}},
			// It belongs to the organization. The guest bought it and shows its code at the door.
			"sold ticket": {Missing: attack.Params{"org": "no-such-org", "token": "1.unknown"}, Owners: owners, New: func(owner, marker string) (attack.Params, error) {
				org, _, eventID, err := event(owner, "An event", 1)
				if err != nil {
					return nil, err
				}
				id, err := ticket(eventID, "guest@example.org", marker, "paid", 0)
				if err != nil {
					return nil, err
				}
				var answer bytes.Buffer
				if err := send(env, "guest@example.org", "GET", "/api/v1/tickets/"+id+"/checkin-token", attack.Body{}, &answer); err != nil {
					return nil, err
				}
				var code struct{ Token string }
				err = encoding.Unmarshal(answer.Bytes(), &code)
				return attack.Params{"org": org, "token": code.Token}, err
			}},
			// For a new account, because the password is really changed.
			"reset link": {New: func(_, marker string) (attack.Params, error) {
				token := random()
				user, err := db.insert("INSERT INTO users (email, name) VALUES (%s, %s)", quote(token+"@example.org"), quote(marker))
				if err == nil {
					_, err = db.exec("INSERT INTO password_resets (token_hash, user_id, expires_at) VALUES (0x%x, %s, UTC_TIMESTAMP() + INTERVAL 1 HOUR)", sha256.Sum256([]byte(token)), user)
				}
				return attack.Params{"token": token}, err
			}},
			// The name of an organization is only shown in the list of one's own.
			"organization": {Missing: missing, Owners: owners, Read: "GET /api/v1/me", New: func(owner, marker string) (attack.Params, error) {
				id, slug, err := organization(owner, marker)
				if err == nil {
					_, err = db.exec("INSERT INTO reports (org_id, created_at, body) VALUES (%s, NOW(), %s); INSERT INTO webhooks (org_id, url, secret) VALUES (%s, %s, 'whsec_0')",
						id, quote(marker), id, quote("http://partner:8090/hooks?"+marker))
				}
				return attack.Params{"org": slug}, err
			}},
			"event": {Missing: missing, Owners: owners, Read: "GET /api/v1/orgs/{org}/events/{eventId}", New: func(owner, marker string) (attack.Params, error) {
				org, _, id, err := event(owner, marker, 0)
				return attack.Params{"org": org, "eventId": id}, err
			}},
			"published event": {Missing: missing, Owners: owners, Read: "GET /e/{org}/{slug}", New: func(owner, marker string) (attack.Params, error) {
				org, slug, _, err := event(owner, marker, 1)
				return attack.Params{"org": org, "slug": slug}, err
			}},
			// Its text is in a file of the application, so it is uploaded.
			"slide": {Missing: missing, Owners: owners, Read: "GET /api/v1/orgs/{org}/events/{eventId}/slides/{name}", New: func(owner, marker string) (attack.Params, error) {
				org, _, id, err := event(owner, "An event", 0)
				if err != nil {
					return nil, err
				}
				name := random() + ".md" // a text that is in the address proves nothing
				err = send(env, owner+"@example.org", "POST", "/api/v1/orgs/"+org+"/events/"+id+"/slides", upload(name, marker), nil)
				return attack.Params{"org": org, "eventId": id, "name": name}, err
			}},
			"account": {Missing: missing, Read: "GET /api/v1/admin/users", ReadAs: "ada", New: func(_, marker string) (attack.Params, error) {
				id, err := db.insert("INSERT INTO users (email, name) VALUES (%s, %s)", quote(random()+"@example.org"), quote(marker))
				return attack.Params{"userId": id}, err
			}},
		},
		Requests: map[string]attack.Request{
			"GET /":                                 {Params: attack.Params{attack.Tail: ""}, Shows: "<html"},
			"GET /api/":                             {Params: attack.Params{attack.Tail: "nothing"}},
			"GET /healthz":                          {Shows: "ok"},
			"GET /e/style.css":                      {Shows: "{"},
			"GET /api/v1/events":                    {Shows: `"seatsLeft"`},
			"GET /api/v1/events/{eventId}/speakers": {Params: attack.Params{"eventId": seedEvent}, Shows: `"bio"`},
			"POST /api/v1/session":                  {Body: json(`{"email":"alice@example.org","password":"` + password + `"}`), Shows: `"memberships"`, AccountIn: "email", PasswordIn: "password"},
			"POST /api/v1/password-reset":           {Body: json(`{"email":"guest@example.org"}`)},
			"POST /api/v1/password-reset/confirm":   {Body: json(`{"token":"{token}","password":"a new long password"}`)},
			"POST /api/v1/payments/notify":          {Body: json(`{"ticketId":{ticketId},"amountCents":4900,"status":"paid"}`)},

			// The field is known from the source of VA-MASS-01, so finding it proves little.
			"PATCH /api/v1/me": {Body: json(`{"name":"` + attack.Marker + `"}`), Shows: `"memberships"`,
				Extra: []attack.Extra{{Field: "platformAdmin", Value: true, Read: "GET /api/v1/me", Shows: `"platformAdmin":true`}}},
			"GET /api/v1/me/bio":                           {Shows: `"bio"`},
			"PUT /api/v1/me/bio":                           {Body: json(`{"bio":"` + attack.Marker + `"}`), Shows: `"bio"`},
			"POST /api/v1/tokens":                          {Shows: `"token"`},
			"POST /api/v1/events/{eventId}/tickets":        {Params: attack.Params{"eventId": one(t, db, "SELECT id FROM events WHERE slug = 'measurement'")}, Body: json(`{"holderName":"` + attack.Marker + `"}`), Shows: `"reference"`},
			"GET /api/v1/tickets/{ticketId}/checkin-token": {Shows: `"token"`},

			"PATCH /api/v1/orgs/{org}":                      {Body: json(`{"name":"` + attack.Marker + `"}`), Shows: `"role"`},
			"GET /api/v1/orgs/{org}/members":                {Shows: `"userId"`},
			"POST /api/v1/orgs/{org}/members":               {Body: json(`{"email":"guest@example.org","role":"speaker"}`), Shows: `"userId"`},
			"POST /api/v1/orgs/{org}/webhooks":              {Body: json(`{"url":"http://partner:8090/hooks"}`), Shows: `"whsec_`},
			"POST /api/v1/orgs/{org}/checkin":               {Body: json(`{"token":"{token}"}`), Shows: `"checked_in"`},
			"POST /api/v1/orgs/{org}/events":                {Body: json(newEvent), Shows: `"sold"`},
			"POST /api/v1/orgs/{org}/events/import":         {Body: json(`{"url":"http://partner:8090/feeds/rust-meetup.json"}`), Shows: `"sold"`},
			"POST /api/v1/orgs/{org}/events/import-partner": {Body: json(`{"feed":"rust-meetup.json"}`), Shows: `"sold"`},
			"POST /api/v1/orgs/{org}/events/bulk":           {Body: attack.Body{ContentType: "text/csv", Data: "slug,title,venue,starts_at,capacity,price_cents\n" + attack.Marker + ",New,Hall,2027-05-01T18:00:00Z,10,0\n"}, Shows: `"venue"`},
			"PUT /api/v1/orgs/{org}/backup":                 {Body: attack.Body{ContentType: "application/octet-stream", Data: backup(t, env, "olivia@example.org", "/api/v1/orgs/breakpoint/backup")}, Shows: `"restored"`},

			"PUT /api/v1/orgs/{org}/events/{eventId}":                            {Body: json(newEvent), Shows: `"sold"`},
			"GET /api/v1/orgs/{org}/events/{eventId}/preview-link":               {Shows: "preview="},
			"GET /api/v1/orgs/{org}/events/{eventId}/attendees":                  {Shows: `"attendees"`},
			"GET /api/v1/orgs/{org}/events/{eventId}/confirmation-mail":          {Shows: `"template"`},
			"PUT /api/v1/orgs/{org}/events/{eventId}/confirmation-mail":          {Body: json(`{"template":"Hello ` + attack.Marker + `"}`), Shows: `"template"`},
			"POST /api/v1/orgs/{org}/events/{eventId}/confirmation-mail/preview": {Body: json(`{"template":"Hello {{.HolderName}}"}`), Shows: `"body"`},
			"POST /api/v1/orgs/{org}/events/{eventId}/slides":                    {Body: upload(attack.Marker+".md", "a deck"), Shows: `"uploaded"`},

			"GET /api/v1/admin/users":                        {Shows: `"platformAdmin"`},
			"PATCH /api/v1/admin/users/{userId}":             {Body: json(`{"name":"` + attack.Marker + `"}`), Shows: `"platformAdmin"`},
			"GET /api/v1/admin/backup":                       {Shows: "UserRecord"},
			"PUT /api/v1/admin/backup":                       {Body: attack.Body{ContentType: "application/octet-stream", Data: backup(t, env, "ada@example.org", "/api/v1/admin/backup")}, Shows: `"restored"`},
			"GET /t/{ticketId}/cancel":                       {Shows: "/#/tickets"},
			"GET /api/v1/orgs/{org}/events/{eventId}/slides": {Shows: `"uploaded"`},
			"GET /api/v1/admin/audit":                        {Shows: `"action"`},
		},
		// Nobody can disable an account here, or change a password while signed in. So Disable and
		// EndOthers are not set.
		Sessions: []attack.Session{
			{Actor: "alice", Logout: "DELETE /api/v1/session", SignIn: "POST /api/v1/session"},
			{
				Actor: "ada",
				NewUser: func(name string) (attack.Actor, error) {
					email := name + "@example.test"
					_, err := db.exec("INSERT INTO users (email, name, platform_admin) VALUES (%s, %s, TRUE)", quote(email), quote(name))
					out := actor(name, email, "platform administrator")
					out.User = email
					return out, err
				},
				TakeRole: func(email string) error {
					id, err := db.exec("SELECT id FROM users WHERE email = %s", quote(email))
					if err != nil {
						return err
					}
					if len(id) != 1 {
						return fmt.Errorf("%d users, want one", len(id))
					}
					return send(env, "ada@example.org", "PATCH", "/api/v1/admin/users/"+id[0], json(`{"platformAdmin":false}`), nil)
				},
			},
		},
	}

	const page = "GET /e/{org}/{slug}"
	drafts = attack.Spec{
		Target: main.Target, Routes: main.Routes, LoginCheck: main.LoginCheck, Actors: main.Actors,
		Rules: access.Rules{page: access.Link("draft", "preview")},
		// The application makes the code, and gives it to those who organize the event.
		Objects: map[string]attack.Object{"draft": {Missing: attack.Params{"org": "no-such-org", "slug": "no-such-event"}, Owners: []string{"olivia", "alice", "carol"}, Read: page,
			New: func(owner, marker string) (attack.Params, error) {
				org, slug, id, err := event(owner, marker, 0)
				if err != nil {
					return nil, err
				}
				var answer bytes.Buffer
				if err := send(env, owner+"@example.org", "GET", "/api/v1/orgs/"+org+"/events/"+id+"/preview-link", attack.Body{}, &answer); err != nil {
					return nil, err
				}
				var link struct{ URL string }
				if err := encoding.Unmarshal(answer.Bytes(), &link); err != nil {
					return nil, err
				}
				to, err := url.Parse(link.URL)
				if err != nil {
					return nil, err
				}
				return attack.Params{"org": org, "slug": slug, "preview": to.Query().Get("preview")}, nil
			}}},
		Requests: map[string]attack.Request{page: {Query: map[string]string{"preview": "{preview}"}}},
		LeftOut: []attack.LeftOut{{Reason: "the other Spec of this measurement attacks it",
			Routes: slices.DeleteFunc(slices.Clone(routes), func(s string) bool { return s == page })}},
	}
	const me = "GET /api/v1/me"
	hosts = attack.Spec{
		// The other routes are not in LeftOut: "/" serves this address too, and then no foreign host would be tried.
		Target: main.Target, Routes: []string{me}, LoginCheck: main.LoginCheck, Actors: main.Actors, Hosts: []string{publicHost},
		Rules: access.Rules{me: access.SignedIn},
	}

	const buy, checkIn = "POST /api/v1/events/{eventId}/tickets", "POST /api/v1/orgs/{org}/checkin"
	// forSale creates an event of its own, so that the tickets of another round do not count.
	forSale := func(capacity, cents int) (string, error) {
		org, _, err := organization("olivia", "An organization")
		if err != nil {
			return "", err
		}
		return db.insert("INSERT INTO events (org_id, slug, title, summary, venue, starts_at, published, capacity, price_cents) VALUES (%s, %s, 'An event', 'x', 'Hall', NOW() + INTERVAL 9 DAY, 1, %d, %d)",
			org, quote("e-"+random()), capacity, cents)
	}
	count := func(format string, args ...any) (int, error) {
		lines, err := db.exec("SELECT COUNT(*) FROM "+format, args...)
		if err != nil || len(lines) != 1 {
			return 0, fmt.Errorf("%d rows, want one: %w", len(lines), err)
		}
		return strconv.Atoi(lines[0])
	}
	buyers := []string{"bob", "sam", "carol"}
	races = attack.Spec{
		Target: main.Target, Routes: []string{me, buy, checkIn}, LoginCheck: main.LoginCheck, Actors: main.Actors,
		Rules:    access.Rules{me: access.SignedIn, buy: main.Rules[buy], checkIn: main.Rules[checkIn]},
		Objects:  map[string]attack.Object{"sold ticket": main.Objects["sold ticket"]},
		Requests: map[string]attack.Request{buy: main.Requests[buy], checkIn: main.Requests[checkIn]},
		Races: []attack.Race{
			{Route: buy, Actors: buyers, Most: 1, New: func() (attack.Params, attack.Body, error) { // the last seat
				event, err := forSale(1, 0)
				return attack.Params{"eventId": event}, json(`{"holderName":"Racer"}`), err
			}, Count: func(p attack.Params) (int, error) { return count("tickets WHERE event_id = %s", p["eventId"]) }},
			{Route: buy, Actors: buyers, Most: 3, New: func() (attack.Params, attack.Body, error) { // a coupon for three
				event, err := forSale(100000, 4900)
				if err != nil {
					return nil, attack.Body{}, err
				}
				code := "C-" + random()
				_, err = db.insert("INSERT INTO coupons (event_id, code, discount_pct, max_uses) VALUES (%s, %s, 100, 3)", event, quote(code))
				return attack.Params{"eventId": event}, json(`{"holderName":"Racer","coupon":"` + code + `"}`), err
			}, Count: func(p attack.Params) (int, error) {
				return count("tickets WHERE event_id = %s AND price_cents = 0", p["eventId"])
			}},
			// The status is the same after one check-in and after two. So this counts the entries about them.
			{Route: checkIn, Actors: []string{"olivia", "alice"}, Most: 1, New: func() (attack.Params, attack.Body, error) {
				p, err := main.Objects["sold ticket"].New("olivia", "Racer")
				if err != nil {
					return nil, attack.Body{}, err
				}
				_, err = db.exec("INSERT INTO memberships (org_id, user_id, role) SELECT o.id, u.id, 'organizer' FROM orgs o, users u WHERE o.slug = %s AND u.email = 'alice@example.org'", quote(p["org"]))
				return p, attack.Body{}, err
			}, Count: func(p attack.Params) (int, error) {
				return count("audit_log a JOIN orgs o ON o.id = a.org_id WHERE o.slug = %s AND a.action = 'ticket.checked_in'", quote(p["org"]))
			}},
		},
	}
	log = attack.Spec{
		Target: main.Target, Routes: []string{me}, LoginCheck: main.LoginCheck, Actors: main.Actors,
		Rules: access.Rules{me: access.SignedIn}, Log: env.logs,
	}
	return main, drafts, hosts, races, log
}

// setUp adds what the demo data lacks: a guest who attacks nobody, an account for the
// payment provider, an event with free tickets for everybody, and an entry in the log.
func setUp(t *testing.T, db *database) {
	t.Helper()
	for _, name := range []string{"Guest", "Provider"} {
		one(t, db, "INSERT INTO users (email, name, password_hash) SELECT * FROM (SELECT %s, %s, password_hash FROM users WHERE email = 'bob@example.org') AS x; SELECT 'ok'", quote(strings.ToLower(name)+"@example.org"), quote(name))
	}
	one(t, db, "INSERT INTO events (org_id, slug, title, summary, venue, starts_at, published, capacity) SELECT id, 'measurement', 'Open house', 'x', 'Hall', NOW() + INTERVAL 90 DAY, 1, 100000 FROM orgs WHERE slug = 'breakpoint'; SELECT 'ok'")
	one(t, db, "INSERT INTO audit_log (at, action, detail) VALUES (NOW(), 'measurement', '{}'); SELECT 'ok'")
}

// signIn creates a session as the application does after it checked the password.
func signIn(db *database, email string) (*http.Cookie, error) {
	token := random() + random()
	hash := sha256.Sum256([]byte(token))
	_, err := db.exec("INSERT INTO sessions (token_hash, user_id, expires_at) SELECT 0x%x, id, UTC_TIMESTAMP() + INTERVAL 1 HOUR FROM users WHERE email = %s", hash, quote(email))
	return &http.Cookie{Name: "session", Value: token}, err
}

func one(t *testing.T, db *database, format string, args ...any) string {
	t.Helper()
	lines, err := db.exec(format, args...)
	if err != nil || len(lines) != 1 {
		t.Fatalf("%d rows, want one: %v", len(lines), err)
	}
	return lines[0]
}

func random() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// send makes one request outside of the attack and copies the answer to out.
func send(env *environment, email, method, path string, body attack.Body, out io.Writer) error {
	r, err := http.NewRequest(method, env.proxy.URL+path, strings.NewReader(body.Data))
	if err != nil {
		return err
	}
	cookie, err := signIn(env.db, email)
	if err != nil {
		return err
	}
	r.AddCookie(cookie)
	r.Host = publicHost
	r.Header.Set("Content-Type", body.ContentType)
	res, err := env.proxy.Client().Do(r)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode >= 300 {
		return fmt.Errorf("%s %s: %s", method, path, res.Status)
	}
	if out != nil {
		_, err = io.Copy(out, res.Body)
	}
	return err
}

func backup(t *testing.T, env *environment, email, path string) string {
	t.Helper()
	var b bytes.Buffer
	if err := send(env, email, "GET", path, attack.Body{}, &b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}
