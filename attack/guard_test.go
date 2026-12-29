package attack

import (
	"crypto/rand"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/guard"
	"github.com/synt0x-lab/gohardenx/internal/seam"
	"github.com/synt0x-lab/gohardenx/route"
)

// diary checks who is signed in and who owns an entry. It does nothing against other sites, sets no
// header, and reads bodies of every size.
type diary struct {
	route.Mux
	owner, text, sessions map[string]string
}

func newDiary() *diary {
	d := &diary{owner: map[string]string{}, text: map[string]string{}, sessions: map[string]string{}}
	user := func(r *http.Request) string {
		c, err := r.Cookie("__Host-session")
		if err != nil {
			return ""
		}
		return d.sessions[c.Value]
	}
	page := func(w http.ResponseWriter, text string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, "<!doctype html><title>Diary</title><p>%s</p>", html.EscapeString(text))
	}
	d.HandleFunc("GET /account", func(w http.ResponseWriter, r *http.Request) {
		if user(r) == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		page(w, user(r)+"@example.test")
	})
	entry := func(h func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if id := r.PathValue("id"); user(r) != "" && d.owner[id] == user(r) {
				h(w, r, id)
				return
			}
			http.NotFound(w, r)
		}
	}
	d.HandleFunc("GET /entries/{id}", entry(func(w http.ResponseWriter, _ *http.Request, id string) { page(w, d.text[id]) }))
	d.HandleFunc("POST /entries/{id}", entry(func(w http.ResponseWriter, r *http.Request, id string) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "too large", http.StatusRequestEntityTooLarge)
			return
		}
		d.text[id] = r.PostFormValue("text")
		page(w, d.text[id])
	}))
	d.HandleFunc("POST /login", func(w http.ResponseWriter, _ *http.Request) { http.SetCookie(w, d.session("anna")) })
	return d
}

func (d *diary) session(name string) *http.Cookie {
	token := rand.Text()
	d.sessions[token] = name
	return guard.Cookie("__Host-session", token, time.Hour)
}

func (d *diary) spec(h http.Handler) Spec {
	actor := func(name string) Actor {
		return Actor{Name: name, Sees: name + "@example.test", Login: func() (Auth, error) {
			c := d.session(name)
			return func(r *http.Request) error { r.AddCookie(c); return nil }, nil
		}}
	}
	return Spec{
		Target: Handler(h), Routes: d.Routes(), LoginCheck: "GET /account", Actors: []Actor{actor("anna"), actor("ben")},
		Rules: access.Rules{
			"GET /account": access.SignedIn, "GET /entries/{id}": access.Owner("entry"), "POST /entries/{id}": access.Owner("entry"),
			"POST /login": access.Public,
		},
		Requests: map[string]Request{"POST /entries/{id}": {Body: Form(url.Values{"text": {Marker}}), MaxBody: 1 << 20}},
		Objects: map[string]Object{"entry": {Read: "GET /entries/{id}", Missing: Params{"id": "999999"}, New: func(owner, marker string) (Params, error) {
			id := strconv.Itoa(len(d.owner) + 1)
			d.owner[id], d.text[id] = owner, marker
			return Params{"id": id}, nil
		}}},
	}
}

func guarded(t testing.TB, h http.Handler, b guard.Basics) http.Handler {
	t.Helper()
	g, err := guard.WithoutRules(h, b)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// Without the guard, the diary has the holes that the guard is there for, and with it none of them.
func TestGuardedDiary(t *testing.T) {
	d := newDiary()
	bare := check(d.spec(d))
	ids := []string{}
	for _, f := range bare.findings {
		note(&ids, f.id)
	}
	slices.Sort(ids)
	want := []string{"GHX-BODY-01", "GHX-CACHE-01", "GHX-CSRF-01", "GHX-HEADER-01", "GHX-HEADER-02", "GHX-HEADER-03", "GHX-HEADER-04"}
	if !slices.Equal(ids, want) {
		t.Errorf("without the guard: got %v, want %v\n%s", ids, want, bare)
	}
	d = newDiary()
	if r := check(d.spec(guarded(t, d, guard.Basics{}))); !r.green() {
		t.Errorf("with the guard:\n%s", r)
	}
}

const usesGuard = "\nThe application uses guard.WithoutRules. That does not check who may open a page:\nit stays the task of the application itself.\n"

func TestReportWithoutRules(t *testing.T) {
	// The report of an application without a guard says nothing about one.
	d := newDiary()
	if r := check(d.spec(d)).String(); strings.Contains(r, "guard") {
		t.Errorf("there is no guard, but the report has one:\n%s", r)
	}
	d = newDiary()
	safe := guarded(t, d, guard.Basics{})
	for name, h := range map[string]http.Handler{
		"alone":           safe,
		"with middleware": http.TimeoutHandler(safe, time.Minute, ""),
	} {
		text := check(d.spec(h)).String()
		if strings.Count(text, usesGuard) != 1 || strings.Contains(text, "Switched off") {
			t.Errorf("%s:\n%s", name, text)
		}
	}
	// The guard may be in front of a part of the application only, and not see the last request.
	last := ""
	part := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		last = r.URL.Path
		if last == "/login" {
			safe.ServeHTTP(w, r)
			return
		}
		d.ServeHTTP(w, r)
	})
	if text := check(d.spec(part)).String(); last == "/login" || strings.Count(text, usesGuard) != 1 {
		t.Errorf("in front of a part, the last request was for %s:\n%s", last, text)
	}
	// Over a network, nobody can ask the guard.
	srv := httptest.NewServer(safe)
	defer srv.Close()
	s := d.spec(safe)
	s.Target = Loopback(srv.URL)
	if text := check(s).String(); strings.Contains(text, "guard") {
		t.Errorf("over a network:\n%s", text)
	}
	// A panic behind the guard does not hide it.
	broken := guarded(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("secret") }), guard.Basics{})
	if text := check(d.spec(broken)).String(); !strings.Contains(text, usesGuard) {
		t.Errorf("after a panic:\n%s", text)
	}
}

func TestOffIsShown(t *testing.T) {
	d := newDiary()
	inside := guarded(t, d, guard.Basics{Off: []guard.Off{{Defence: "body", Reason: "the\nproxy  has a limit"}}})
	h := guarded(t, inside, guard.Basics{Off: []guard.Off{
		{Defence: "csrf", Route: "POST /webhooks/stripe", Reason: "Stripe signs its requests"},
		{Defence: "cache", Route: "GET /entries/7", Reason: "everybody may see it"},
	}})
	s := d.spec(h)
	r := check(s)
	const want = usesGuard + "\nSwitched off in guard:\n  csrf on POST /webhooks/stripe: Stripe signs its requests\n" +
		"  cache on GET /entries/7: everybody may see it\n  body on every route: the proxy has a limit\n\n" // each once
	if text := r.String(); !r.green() || !strings.Contains(text, want) {
		t.Errorf("got\n%s\nwant%s", text, want)
	}
}

func init() {
	routes := map[string][]string{
		"headers": {"GET /account", "GET /entries/{id}"}, "cache": {"GET /account", "GET /entries/{id}"},
		"csrf": {"POST /entries/{id}"}, "body": {"POST /entries/{id}"}, "host": {"GET /account", "GET /entries/{id}"},
	}
	proof := func(b guard.Basics, h func(testing.TB, *diary, http.Handler) http.Handler, proofs ...Proof) func(*testing.T) {
		return func(t *testing.T) {
			ProveRoutes(t, func(t *testing.T, off string) Spec {
				d := newDiary()
				g := guarded(t, h(t, d, d), b)
				trace := &Trace{}
				if off != "" {
					g = Without(t, g, trace, off)
				}
				s := d.spec(g)
				s.Trace, s.Hosts = trace, b.Hosts
				return s
			}, append(proofs, Proof{Routes: []string{"POST /login"}, Unproven: "a test"}, Proof{Routes: rest(routes, proofs), Unproven: "another defence"})...)
		}
	}
	same := func(_ testing.TB, _ *diary, h http.Handler) http.Handler { return h }
	add := func(name string, green bool, want, not []string, run func(*testing.T)) {
		c := proofCases["no proofs"] // for its type
		c.run, c.green, c.want, c.not = run, green, want, not
		proofCases[name] = c
	}
	for defence, ids := range map[string][]string{"headers": {"GHX-HEADER-01", "GHX-HEADER-02", "GHX-HEADER-03", "GHX-HEADER-04"},
		"cache": {"GHX-CACHE-01"}, "csrf": {"GHX-CSRF-01"}, "body": {"GHX-BODY-01"}, "host": {"GHX-HOST-01"}} {
		b := guard.Basics{}
		if defence == "host" {
			b.Hosts = []string{"app.example.com"}
		}
		p := Proof{Defence: defence, Routes: routes[defence], Runs: []string{defence}}
		add("guard, "+defence, true, append(ids, "GUARDED  "+defence+":"), []string{"UNGUARDED", "UNPROVEN", "nothing to take out"},
			proof(b, same, p))
		// The application has the same defence itself, so the loss of this one shows nowhere.
		add("guard, "+defence+" twice", false, []string{"UNGUARDED  " + defence, "An attack reached the code in its place (" + defence + ")"}, []string{"\nGUARDED", "UNPROVEN"},
			proof(b, func(t testing.TB, _ *diary, h http.Handler) http.Handler { return guarded(t, h, b) }, p))
	}
	for name, c := range map[string]struct {
		h    func(testing.TB) http.Handler
		off  string
		want string
	}{
		"another handler": {func(testing.TB) http.Handler { return http.NotFoundHandler() }, "csrf",
			"gohardenx: Without: the handler must be the one that guard returned, without anything around it"},
		"something around it": {func(t testing.TB) http.Handler {
			return http.TimeoutHandler(guarded(t, newDiary(), guard.Basics{}), time.Minute, "")
		}, "csrf",
			"the handler must be the one that guard returned"},
		"no handler":      {func(testing.TB) http.Handler { return nil }, "csrf", "the handler must be the one that guard returned"},
		"unknown defence": {func(t testing.TB) http.Handler { return guarded(t, newDiary(), guard.Basics{}) }, "owner", `gohardenx: Without: WithoutRules has no defence "owner"; it has headers, cache, host, csrf and body`},
		"no hosts":        {func(t testing.TB) http.Handler { return guarded(t, newDiary(), guard.Basics{}) }, "host", `gohardenx: Without: Basics.Hosts is empty, so there is no "host" to take out`},
		"time":            {func(t testing.TB) http.Handler { return guarded(t, newDiary(), guard.Basics{}) }, "time", `gohardenx: Without: the time limits are those of the server, so give attack.Server an http.Server without them`},
		"off anyway": {func(t testing.TB) http.Handler {
			return guarded(t, newDiary(), guard.Basics{Off: []guard.Off{{Defence: "csrf", Reason: "a test"}}})
		}, "csrf", `gohardenx: Without: "csrf" is switched off everywhere, so there is nothing to take out`},
		"twice": {func(t testing.TB) http.Handler {
			return Without(t, guarded(t, newDiary(), guard.Basics{}), nil, "csrf")
		}, "csrf",
			`gohardenx: Without: "csrf" was taken out before`},
	} {
		add("guard, "+name, false, []string{c.want}, nil, func(t *testing.T) { Without(t, c.h(t), nil, c.off) })
	}
	// A program without the package guard.
	add("guard, not there", false, []string{"gohardenx: Without needs the handler that package guard returned"}, nil, func(t *testing.T) {
		seam.Without = nil
		Without(t, newDiary(), nil, "csrf")
	})
	add("guard, nobody asked", true, []string{`gohardenx: Without had nothing to take out: "csrf" would have looked at no request`}, nil, func(t *testing.T) {
		Without(t, guarded(t, newDiary(), guard.Basics{}), nil, "csrf")
	})
}

// rest returns the attacked routes that the proofs do not name.
func rest(routes map[string][]string, proofs []Proof) []string {
	var out []string
	for _, list := range routes {
		for _, r := range list {
			if !slices.ContainsFunc(proofs, func(p Proof) bool { return slices.Contains(p.Routes, r) }) {
				note(&out, r)
			}
		}
	}
	slices.Sort(out)
	return out
}

// Two defences can be missing at once, and the handler that guard returned stays as it was.
func TestWithoutChangesNothingElse(t *testing.T) {
	h := guarded(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }), guard.Basics{})
	trace := &Trace{}
	one := Without(t, h, trace, "csrf")
	two := Without(t, one, trace, "cache")
	for name, c := range map[string]struct {
		h      http.Handler
		status int
		cache  string
	}{"complete": {h, 403, "no-store"}, "without csrf": {one, 204, "no-store"}, "without both": {two, 204, ""}} {
		r := httptest.NewRequest("POST", "/", nil)
		r.Header.Set("Sec-Fetch-Site", "cross-site")
		rec := httptest.NewRecorder()
		c.h.ServeHTTP(rec, r)
		if rec.Code != c.status || rec.Header().Get("Cache-Control") != c.cache || rec.Header().Get("X-Frame-Options") != "DENY" {
			t.Errorf("%s: got %d and %v", name, rec.Code, rec.Header())
		}
	}
	if got := trace.names(); !slices.Equal(got, []string{"cache", "csrf"}) {
		t.Errorf("Trace has %v", got)
	}

	// Where the application has switched the defence off, there was nothing to take out.
	trace = &Trace{}
	h = Without(t, guarded(t, http.NotFoundHandler(), guard.Basics{Off: []guard.Off{{Defence: "csrf", Route: "POST /a", Reason: "a test"}}}), trace, "csrf")
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/a", nil))
	if got := trace.names(); len(got) > 0 {
		t.Errorf("on the route of Off, Trace has %v", got)
	}
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/b", nil))
	if got := trace.names(); !slices.Equal(got, []string{"csrf"}) {
		t.Errorf("on another route, Trace has %v", got)
	}
}

// The attacks must not bring the guard into a program that does not use it.
func TestAttackWithoutGuard(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", ".").Output()
	if err != nil {
		t.Skipf("go list is not available: %v", err)
	}
	if slices.Contains(strings.Fields(string(out)), "github.com/synt0x-lab/gohardenx/guard") {
		t.Error("attack needs the package guard")
	}
}
