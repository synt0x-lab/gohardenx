package attack

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/guard"
	"github.com/synt0x-lab/gohardenx/route"
)

// ledger is an application that checks nothing itself. The guard and the attacks get the same rules.
type ledger struct {
	mux         route.Mux
	owner, text map[string]string
	rules       access.Rules
	basics      guard.Basics
	equal       bool // no role is limited
	noOwner     bool // no rule needs Owns
}

// newLedger has three routes for an entry, with the same rule.
func newLedger(rule access.Rule) *ledger {
	a := &ledger{owner: map[string]string{}, text: map[string]string{}, rules: access.Rules{
		"GET /me": access.AnyOf(access.Roles("user", "admin", "token")), "GET /entries/{id}": rule, "POST /entries/{id}": rule,
		"GET /all/{id}": access.AnyOf(access.Owner("entry"), access.Roles("admin")),
	}}
	page := func(w http.ResponseWriter, text string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, "<!doctype html><title>Entries</title><p>%s</p>", html.EscapeString(text))
	}
	a.mux.HandleFunc("GET /me", func(w http.ResponseWriter, r *http.Request) {
		u := guard.UserOf(r)
		page(w, u.ID+"-"+u.Roles[0]+"@example.test")
	})
	entry := func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if a.owner[id] == "" {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodPost {
			a.text[id] = r.PostFormValue("text")
		}
		page(w, a.text[id])
	}
	a.mux.HandleFunc("GET /entries/{id}", entry)
	a.mux.HandleFunc("/all/{id}", entry)
	a.mux.HandleFunc("POST /entries/{id}", entry)
	return a
}

func (a *ledger) start() (http.Handler, error) {
	c := guard.Config{Basics: a.basics, Rules: a.rules, Roles: []string{"user", "admin"}, Limited: []string{"token"},
		User: func(r *http.Request) (guard.User, error) {
			id, role, ok := strings.Cut(r.Header.Get("Authorization"), " ")
			if !ok {
				return guard.User{}, nil
			}
			return guard.User{ID: id, Roles: []string{role}}, nil
		},
		Owns: guard.Owns{
			"entry": func(_ context.Context, u guard.User, id map[string]string) (bool, error) {
				return a.owner[id["id"]] == u.ID, nil
			},
		},
	}
	if a.equal {
		c.Roles, c.Limited = append(c.Roles, c.Limited...), nil
	}
	if a.noOwner {
		c.Owns = nil
	}
	return guard.WithRules(&a.mux, c)
}

func (a *ledger) spec(h http.Handler) Spec {
	actor := func(name, user, role string) Actor {
		return Actor{Name: name, User: user, Role: role, Sees: user + "-" + role + "@example.test", Login: func() (Auth, error) {
			return func(r *http.Request) error { r.Header.Set("Authorization", user+" "+role); return nil }, nil
		}}
	}
	post := Request{Body: Form(url.Values{"text": {Marker}})}
	requests := map[string]Request{"POST /entries/{id}": post}
	if len(a.rules["GET /entries/{id}"].Objects) == 0 { // then nothing else says what the address is
		post.Params = Params{"id": "1"}
		requests = map[string]Request{"POST /entries/{id}": post, "GET /entries/{id}": {Params: Params{"id": "1"}}}
	}
	return Spec{
		Target: Handler(h), Routes: a.mux.Routes(), LoginCheck: "GET /me", Rules: a.rules,
		Actors:   []Actor{actor("anna", "anna", "user"), actor("ben", "ben", "user"), actor("root", "root", "admin"), actor("token of anna", "anna", "token")},
		Requests: requests,
		Objects: map[string]Object{"entry": {Read: "GET /all/{id}", Missing: Params{"id": "999999"}, New: func(owner, marker string) (Params, error) {
			id := strconv.Itoa(len(a.owner) + 1)
			a.owner[id], a.text[id] = owner, marker
			return Params{"id": id}, nil
		}}},
	}
}

// Both read the same rules. What one of them understands in another way would show here: the
// attacks try what each rule forbids and what it allows, and the application checks nothing itself.
func TestSameRulesAsAttack(t *testing.T) {
	parts := []access.Rule{
		access.Roles("admin"), access.Roles("user", "token"), access.Owner("entry").WithRole("user"), access.Owner("entry").WithRole("token", "admin", "user"),
	}
	rules := []access.Rule{access.Public.On("entry"), access.Nobody, access.AnyOf(access.Public, access.Roles("admin")).On("entry")}
	for set := 1; set < 1<<len(parts); set++ {
		var some []access.Rule
		for i, p := range parts {
			if set>>i&1 == 1 {
				some = append(some, p)
			}
		}
		rule := access.AnyOf(some...)
		if len(rule.Objects) == 0 {
			rule = rule.On("entry")
		}
		rules = append(rules, rule)
	}
	for _, rule := range rules {
		a := newLedger(rule)
		// Everywhere else an owner without a role would let the token in.
		a.rules["GET /all/{id}"] = access.AnyOf(access.Owner("entry").WithRole("user", "token"), access.Roles("admin"))
		h, err := a.start()
		if err != nil {
			t.Errorf("%+v: %v", rule, err)
			continue
		}
		if r := check(a.spec(h)); !r.green() {
			t.Errorf("%+v:\n%s", rule, r)
		}
	}
}

// A rule that the attacks cannot read must not start.
func TestAttackRefusesGuardRefuses(t *testing.T) {
	structural := []string{"Nobody is combined with something else", "WithRole is used without Owner", "WithRole names no role", "the rule is ambiguous",
		"the rule has an unknown grant", "Public is combined with Link", "the rule has two different codes", "Link names no code"}
	branches := []access.Rule{
		access.Public, access.SignedIn, access.Nobody, access.Roles("admin"), access.Owner("entry"), access.Owner("entry").WithRole("user"), access.Owner("entry").WithRole(),
		access.Owner("other"), access.Roles("admin").WithRole("user"), access.SignedIn.On("entry"), access.Link("entry", "id"), access.Link("entry", "code"), access.Link("entry", " "),
		access.Link("other", "id"), {Grants: []access.Grant{{Who: "friend"}}}, {Grants: []access.Grant{{}}}, access.Nobody.On("entry"), access.Nobody.RevealsExistence(),
		access.Link("entry", "id").WithRole("user"), access.Owner("entry").On("other"),
	}
	seen := map[string]int{}
	for i, one := range branches {
		for _, two := range branches[i:] {
			rule := access.AnyOf(one, two)
			a := newLedger(rule)
			a.basics.Off = []guard.Off{{Defence: "link", Route: "GET /entries/{id}", Reason: "a test"}, {Defence: "link", Route: "POST /entries/{id}", Reason: "a test"}}
			if !slices.ContainsFunc(rule.Grants, func(g access.Grant) bool { return g.Who == access.WhoLink }) {
				a.basics.Off = nil
			}
			r := &runner{spec: a.spec(http.NotFoundHandler()), users: []string{"anna", "ben"}}
			_, prob := r.plan(pattern{method: "GET", path: "/entries/{id}"}, rule)
			if prob == nil || !slices.Contains(structural, prob.title) {
				continue
			}
			seen[prob.title]++
			// That is a mistake of the rule itself, so it needs its own line.
			if _, err := a.start(); err == nil || !strings.Contains(err.Error(), "\n  GET /entries/{id}: ") {
				t.Errorf("%+v: attack says %q, and guard says %v", rule, prob.title, err)
			}
		}
	}
	for _, title := range structural {
		if seen[title] == 0 {
			t.Errorf("no rule of this test is wrong like this: %s", title)
		}
	}
}

func TestReportWithRules(t *testing.T) {
	report := func(b guard.Basics) string {
		t.Helper()
		a := newLedger(access.Owner("entry").WithRole("user"))
		a.rules["GET /all/{id}"], a.basics = access.AnyOf(access.Owner("entry").WithRole("user"), access.Roles("admin")), b
		h, err := a.start()
		if err != nil {
			t.Fatal(err)
		}
		r := check(a.spec(h))
		if !r.green() {
			t.Errorf("got\n%s", r)
		}
		return r.String()
	}
	if text := report(guard.Basics{}); strings.Contains(text, "guard") {
		t.Errorf("nothing is switched off, but the report has\n%s", text)
	}
	text := report(guard.Basics{Off: []guard.Off{{Defence: "csrf", Route: "POST /entries/{id}", Reason: "only programs\nuse it"}, {Defence: "body", Reason: "the proxy has a limit"}}})
	if strings.Contains(text, "WithoutRules") || !strings.Contains(text, "\n\nSwitched off in guard:\n  csrf on POST /entries/{id}: only programs use it\n  body on every route: the proxy has a limit\n") {
		t.Errorf("got\n%s", text)
	}
	// What was refused, and why, is only in the log of the application.
	a := newLedger(access.Owner("entry").WithRole("user"))
	a.rules["GET /all/{id}"] = access.AnyOf(access.Owner("entry").WithRole("user"), access.Roles("admin"))
	h, err := a.start()
	if err != nil {
		t.Fatal(err)
	}
	s := a.spec(h)
	s.Actors[1].Login = func() (Auth, error) {
		return func(r *http.Request) error { r.Header.Set("Authorization", "ben internal-role"); return nil }, nil
	}
	if text := check(s).String(); strings.Contains(text, "internal-role") || strings.Contains(text, "neither in Roles") {
		t.Errorf("got\n%s", text)
	}
}

// The defences of WithoutRules can be taken out here too, and nothing else changes.
func TestWithoutOnRules(t *testing.T) {
	a := newLedger(access.Owner("entry").WithRole("user"))
	a.rules["GET /all/{id}"] = access.Owner("entry").WithRole("user")
	a.basics = guard.Basics{MaxBody: 5, Off: []guard.Off{{Defence: "cache", Route: "GET /me", Reason: "a test"}}}
	h, err := a.start()
	if err != nil {
		t.Fatal(err)
	}
	a.owner["1"] = "anna"
	send := func(h http.Handler, method, address, user, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, address, strings.NewReader(body))
		r.Header.Set("Authorization", user)
		if method == "POST" {
			r.Header.Set("Sec-Fetch-Site", "cross-site")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}
	for defence, c := range map[string]struct {
		post int
		body string
		has  string // the header that is gone
	}{
		"headers": {403, "", "X-Frame-Options"}, "cache": {403, "", "Cache-Control"}, "csrf": {200, "", ""}, "body": {200, strings.Repeat("x", 6), ""},
	} {
		trace := &Trace{}
		out := Without(t, h, trace, defence)
		if defence == "body" { // csrf would refuse it first
			out = Without(t, out, nil, "csrf")
		}
		if rec := send(out, "POST", "/entries/1", "anna user", c.body); rec.Code != c.post {
			t.Errorf("without %s: got %d", defence, rec.Code)
		}
		if got := trace.names(); !slices.Equal(got, []string{defence}) {
			t.Errorf("without %s: Trace has %v", defence, got)
		}
		if rec := send(out, "GET", "/entries/1", "ben user", ""); rec.Code != 404 || c.has != "" && rec.Header().Get(c.has) != "" {
			t.Errorf("without %s, somebody else: got %d and %v", defence, rec.Code, rec.Header())
		}
		if rec := send(h, "POST", "/entries/1", "anna user", ""); rec.Code != 403 || rec.Header().Get("X-Frame-Options") != "DENY" || rec.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("without %s, the first handler: got %d and %v", defence, rec.Code, rec.Header())
		}
	}
	trace := &Trace{}
	if send(Without(t, h, trace, "cache"), "GET", "/me", "anna user", ""); len(trace.names()) > 0 {
		t.Errorf("where the application has switched it off, Trace has %v", trace.names())
	}
}

func init() {
	c := proofCases["no proofs"] // for its type
	c.green, c.not = false, nil
	c.want = []string{`gohardenx: Without: WithRules has no defence "link"; it has headers, cache, host, csrf, body, sign-in, roles and owner`}
	c.run = func(t *testing.T) {
		a := newLedger(access.Public)
		a.rules["GET /all/{id}"] = access.Owner("entry").WithRole("user")
		h, err := a.start()
		if err != nil {
			t.Fatal(err)
		}
		Without(t, h, nil, "link")
	}
	proofCases["guard, a link"] = c
}
