package attack

import (
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/gohardenx/access"
)

const (
	apiMe    = "GET /api/me"
	apiRead  = "GET /api/notes/{id}"
	apiWrite = "PUT /api/notes/{id}"
	apiName  = "POST /api/profile"
)

// overdueApp is loginApp with an API that looks at the login in its own way, and that is where the faults are.
// Each login can also run out.
type overdueApp struct {
	*loginApp
	given   map[string]string // every login that there ever was, with its user
	expired map[string]bool
	over    time.Time // of the last logout or Expire

	keepsEnded, keepsExpired string        // the route that still lets such a login in; account is LoginCheck
	lag                      time.Duration // and for how long; 0 is for ever
	sent                     map[string][]time.Duration
	after                    func(w http.ResponseWriter, r *http.Request) bool // once a login is over: it has answered
	refuse                   func(w http.ResponseWriter, r *http.Request)
	everywhere               bool // LoginCheck uses refuse, too
	remembers                bool // a route of the API lets a login in that it has seen before
	seen                     map[string]bool
}

func newOverdueApp(t *testing.T, token bool) *overdueApp {
	a := &overdueApp{loginApp: newLoginApp(t, token), given: map[string]string{}, expired: map[string]bool{}, sent: map[string][]time.Duration{}, seen: map[string]bool{},
		refuse: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) }}
	page := func(route string, h func(w http.ResponseWriter, r *http.Request, me string)) {
		a.HandleFunc(route, func(w http.ResponseWriter, r *http.Request) {
			secret := a.secretOf(r)
			me, known := a.given[secret]
			_, in := a.signedIn(secret)
			if a.over != (time.Time{}) && a.after != nil && a.after(w, r) {
				return
			}
			kept := ""
			if known && !in {
				a.sent[route] = append(a.sent[route], a.time.at.Sub(a.over))
				if kept = a.keepsEnded; a.expired[secret] {
					kept = a.keepsExpired
				}
			}
			if in && r.Method == http.MethodGet {
				a.seen[secret] = true
			}
			if !in && a.remembers && a.seen[secret] {
				kept = route
			}
			if !in && (kept != route || a.lag > 0 && a.time.at.Sub(a.over) > a.lag) {
				a.refuse(w, r)
				return
			}
			if !in {
				a.trace.Ran("own check")
			}
			h(w, r, me)
		})
	}
	own := func(w http.ResponseWriter, r *http.Request, me string) bool {
		if a.notes[r.PathValue("id")][0] != me {
			http.NotFound(w, r)
			return false
		}
		return true
	}
	page(apiMe, func(w http.ResponseWriter, _ *http.Request, me string) { _, _ = io.WriteString(w, me+"@example.test") })
	page(apiRead, func(w http.ResponseWriter, r *http.Request, me string) {
		if own(w, r, me) {
			_, _ = io.WriteString(w, a.notes[r.PathValue("id")][1])
		}
	})
	page(apiWrite, func(w http.ResponseWriter, r *http.Request, me string) {
		if own(w, r, me) {
			b, _ := io.ReadAll(r.Body)
			a.notes[r.PathValue("id")] = [2]string{me, string(b)}
		}
	})
	page(apiName, func(w http.ResponseWriter, _ *http.Request, _ string) { _, _ = io.WriteString(w, "saved") })
	return a
}

// ServeHTTP notices a logout. LoginCheck has its fault here.
func (a *overdueApp) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	secret := a.secretOf(r)
	if r.Method+" "+r.URL.Path == account && a.expired[secret] && a.keepsExpired == account {
		_, _ = io.WriteString(w, a.given[secret]+"@example.test")
		return
	}
	if _, in := a.signedIn(secret); r.Method+" "+r.URL.Path == account && a.everywhere && !in {
		a.refuse(w, r)
		return
	}
	a.loginApp.ServeHTTP(w, r)
	if r.Method+" "+r.URL.Path == logout {
		a.over = a.time.at
	}
}

func (a *overdueApp) spec() Spec {
	s := a.loginApp.spec()
	s.Target, s.Routes, s.Trace = Handler(a), a.Routes(), a.trace
	for i := range s.Actors {
		name := s.Actors[i].Name
		s.Actors[i].Login = func() (Auth, error) {
			secret := a.start(name)
			a.given[secret] = name
			return a.with(secret), nil
		}
	}
	s.Rules[apiMe], s.Rules[apiRead], s.Rules[apiWrite], s.Rules[apiName] = access.SignedIn, access.Owner("note"), access.Owner("note"), access.SignedIn
	s.Requests[apiWrite] = Request{Body: Body{ContentType: "text/plain", Data: Marker}}
	s.Requests[apiName] = Request{Body: Form(url.Values{"name": {Marker}}), Shows: "saved"}
	s.Sessions = []Session{{Actor: "anna", Logout: logout, Expire: func(user string) error {
		for secret, name := range a.given {
			if name == user {
				delete(a.sessions, secret)
				a.ended[secret], a.expired[secret] = true, true
			}
		}
		a.over = a.time.at
		return nil
	}}}
	return s
}

// Each route that forgets that a login is over is found, as one finding, and nothing else is.
func TestOverdueLogin(t *testing.T) {
	apis := []string{apiMe, apiRead, apiWrite, apiName}
	for kind, token := range bothKinds {
		a := newOverdueApp(t, token)
		r := check(a.spec())
		if !r.green() {
			t.Errorf("%s: want green, got:\n%s", kind, r)
		}
		for _, route := range apis {
			if got := len(a.sent[route]); got != 2 {
				t.Errorf("%s: %s got %d requests with a login that is over, want one after the logout and one after Expire", kind, route, got)
			}
		}
		a.noSecrets(t, r)
		for _, route := range apis {
			for _, id := range []string{afterLogout, afterExpire} {
				a := newOverdueApp(t, token)
				if id == afterLogout {
					a.keepsEnded = route
				} else {
					a.keepsExpired = route
				}
				r := check(a.spec())
				wantRepair(t, r)
				if len(r.findings) != 1 || r.findings[0].id != id || r.findings[0].route != route || r.findings[0].verdict != broken {
					t.Errorf("%s: want only %s on %s, got:\n%s", kind, id, route, r)
				}
				if got := strings.Contains(r.String(), "is tried on each route since v0.9.0"); got != (id == afterLogout) {
					t.Errorf("%s: whether the report says what is new: %t\n%s", kind, got, r)
				}
				a.noSecrets(t, r)
			}
		}
	}
}

// A login that ends by itself within two seconds refuses for that reason, whatever Expire or the logout does.
func TestOverdueShortLogin(t *testing.T) {
	for _, only := range []string{"Expire", "Logout"} {
		a := newOverdueApp(t, false)
		s := a.spec()
		if only == "Expire" {
			s.Sessions[0].Logout = ""
		} else {
			s.Sessions[0].Expire = nil
		}
		born, login, inner := map[string]time.Time{}, s.Actors[0].Login, s.Target.do
		s.Actors[0].Login = func() (Auth, error) {
			auth, err := login()
			for secret := range a.given {
				if born[secret].IsZero() {
					born[secret] = a.time.at
				}
			}
			return auth, err
		}
		s.Target.do = func(r *http.Request) exchange {
			if secret := a.secretOf(r); a.given[secret] == "anna" && a.time.at.Sub(born[secret]) > time.Second {
				delete(a.sessions, secret)
			}
			return inner(r)
		}
		if r := check(s); r.count(broken) > 0 || r.count(inconclusive) != 1 || !strings.Contains(r.String(), "the login of anna is not alive") {
			t.Errorf("%s: want one INCONCLUSIVE, got:\n%s", only, r)
		}
	}
}

// The API remembers each login that it has seen on a GET, and no logout tells it that one is over. LoginCheck
// has no part in that, so only a login that was used there before shows it.
func TestOverdueRemembered(t *testing.T) {
	for kind, token := range bothKinds {
		a := newOverdueApp(t, token)
		a.remembers = true
		r := check(a.spec())
		for _, id := range []string{afterLogout, afterExpire} {
			for _, route := range []string{apiMe, apiRead, apiWrite, apiName} {
				if !slices.ContainsFunc(r.findings, func(f *finding) bool { return f.id == id && f.route == route && f.verdict == broken }) {
					t.Errorf("%s: want %s on %s, got:\n%s", kind, id, route, r)
				}
			}
		}
		if len(r.findings) != 8 {
			t.Errorf("%s: want 8 findings, got:\n%s", kind, r)
		}
		a.noSecrets(t, r)
	}
	// The route lets in only the first login of a user. So a refusal of a later one says nothing.
	a := newOverdueApp(t, false)
	s := a.spec()
	inner, first := s.Target.do, map[string]string{}
	s.Target.do = func(r *http.Request) exchange {
		secret := a.secretOf(r)
		if _, in := a.signedIn(secret); in && r.URL.Path == "/api/me" {
			me := a.given[secret]
			if first[me] == "" {
				first[me] = secret
			}
			if first[me] != secret {
				return exchange{status: http.StatusUnauthorized}
			}
		}
		return inner(r)
	}
	r, other := check(s), check(newOverdueApp(t, false).spec())
	if line := apiMe + " after the logout: it did not let this login in before either"; r.count(broken) > 0 || !strings.Contains(r.String(), line) || r.heldOn[apiMe] >= other.heldOn[apiMe] {
		t.Errorf("only the first login: want the line %q and less than %d checks, got %d:\n%s", line, other.heldOn[apiMe], r.heldOn[apiMe], r)
	}
}

// If LoginCheck lets the login in, that is one cause and one finding. The report says what was not tried.
func TestOverdueOneCause(t *testing.T) {
	a := newOverdueApp(t, false)
	a.keepsLogin = true
	r := check(a.spec())
	if len(r.findings) != 1 || r.findings[0].id != afterLogout || r.findings[0].route != logout ||
		!strings.Contains(r.String(), "every route that anna may use, with a login from before the logout: see the finding about it above") {
		t.Errorf("the logout ends nothing: want one finding and a line, got:\n%s", r)
	}
	a = newOverdueApp(t, false)
	a.keepsExpired = account
	r = check(a.spec())
	wantRepair(t, r)
	if len(r.findings) != 1 || r.findings[0].id != afterExpire || r.findings[0].route != account ||
		!strings.Contains(r.String(), "every route that anna may use, with a login from before Expire: see the finding about it above") {
		t.Errorf("LoginCheck forgets the time: want one finding and a line, got:\n%s", r)
	}
}

// A page that turns somebody away may look different on each route, and need not have the status of an error.
func TestOverdueRefusals(t *testing.T) {
	const over = "Your session is over. Please sign in."
	for name, refuse := range map[string]func(http.ResponseWriter, *http.Request){
		"404": http.NotFound,
		"403": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) },
		"redirect": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/login?next="+r.URL.Path, http.StatusSeeOther)
		},
		"page": func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, over) },
	} {
		a := newOverdueApp(t, false)
		a.refuse, a.everywhere = refuse, name == "redirect"
		s := a.spec()
		s.Refusals = func(string) []Refusal { return []Refusal{{Body: over}} }
		if r := check(s); !r.green() || len(r.endedUntried) > 0 || r.heldOn[apiRead] < 2 {
			t.Errorf("%s: want green, got:\n%s", name, r)
		}
		// Without the page in Refusals, nobody can tell.
		if s.Refusals = nil; name == "page" {
			if r := check(s); r.green() || r.count(broken) > 0 {
				t.Errorf("%s, not in Refusals: want INCONCLUSIVE, got:\n%s", name, r)
			}
		}
	}
	// A route with a page of its own, which a visitor gets too.
	a := newOverdueApp(t, false)
	a.refuse = func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/notes/") && r.Method == http.MethodGet {
			_, _ = io.WriteString(w, "There is no such note.")
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}
	s := a.spec()
	inner := s.Target.do
	s.Target.do = func(r *http.Request) exchange { // and whoever is signed in gets it for the note of somebody else
		out := inner(r)
		if out.status == http.StatusNotFound && strings.HasPrefix(r.URL.Path, "/api/notes/") && r.Method == http.MethodGet {
			out.status, out.body = http.StatusOK, "There is no such note."
		}
		return out
	}
	if r := check(s); !r.green() {
		t.Errorf("a page of its own: want green, got:\n%s", r)
	}
}

// A login may live on as long as Within says. Each route gets one request, when that is over: a write is a real one.
func TestOverdueWithin(t *testing.T) {
	const within = 2 * time.Second
	for lag, want := range map[time.Duration]string{1900 * time.Millisecond: "", 20 * time.Second: afterLogout} {
		a := newOverdueApp(t, false)
		a.keepsEnded, a.lag = apiWrite, lag
		s := a.spec()
		s.Sessions[0].Within = within
		r := check(s)
		if want == "" && !r.green() || want != "" && (len(r.findings) != 1 || r.findings[0].id != want || !strings.Contains(r.String(), "later than Within allows, which is 2s")) {
			t.Errorf("the route forgets it for %s: want %q, got:\n%s", lag, want, r)
		}
		for _, route := range []string{apiRead, apiWrite} {
			if got := a.sent[route]; len(got) != 2 || slices.Min(got) < within {
				t.Errorf("%s: want one request after each end, and after Within, got %v", route, got)
			}
		}
	}
}

// Something else than the login may be why a request is refused. Then it proves nothing.
func TestOverdueOtherReason(t *testing.T) {
	// A quota that was used up in the meantime: the route refuses everybody, and would let the login in.
	a := newOverdueApp(t, false)
	a.keepsEnded = apiWrite
	a.after = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodPut {
			w.WriteHeader(http.StatusForbidden)
			return true
		}
		return false
	}
	b := newOverdueApp(t, false)
	r, other := check(a.spec()), check(b.spec())
	if line := apiWrite + " after the logout: it now refuses a login that works, too"; r.count(broken) > 0 || !strings.Contains(r.String(), line) || r.heldOn[apiWrite] != other.heldOn[apiWrite]-2 {
		t.Errorf("a quota: want the line %q and two checks less than %d, got %d:\n%s", line, other.heldOn[apiWrite], r.heldOn[apiWrite], r)
	}
	// A limit of requests.
	a = newOverdueApp(t, false)
	a.after = func(w http.ResponseWriter, _ *http.Request) bool {
		w.WriteHeader(http.StatusTooManyRequests)
		return true
	}
	if r := check(a.spec()); r.green() || r.count(broken) > 0 || !strings.Contains(r.String(), "a rate limit is not a refusal") {
		t.Errorf("a limit: want INCONCLUSIVE, got:\n%s", r)
	}
	// On the way, the application begins to refuse every login.
	a = newOverdueApp(t, false)
	s := a.spec()
	inner, closed := s.Target.do, false
	s.Target.do = func(r *http.Request) exchange {
		closed = closed || r.URL.Path == "/api/me" && a.over != (time.Time{})
		if closed {
			return exchange{status: http.StatusUnauthorized}
		}
		return inner(r)
	}
	if r := check(s); r.green() || !strings.Contains(r.String(), "nobody gets in at the end of the attacks after the logout") {
		t.Errorf("closed on the way: want INCONCLUSIVE, got:\n%s", r)
	}
}

// Without a logout that works, no route gets such a login. The report says so, also in a run about one route.
func TestOverdueNoLogout(t *testing.T) {
	const line = "every route that anna may use, with a login from before the logout: see the finding about it above"
	for name, tt := range map[string]struct {
		change func(*overdueApp, *Spec)
		want   string
	}{
		"the same login each time": {func(a *overdueApp, s *Spec) {
			secret := a.start("anna")
			a.given[secret] = "anna"
			s.Actors[0].Login = func() (Auth, error) { return a.with(secret), nil }
			s.Sessions[0].Expire = nil
		}, "Login returned the same credentials twice"},
		"the logout is refused": {func(a *overdueApp, _ *Spec) { a.csrf = true }, "the logout was refused"},
	} {
		for _, only := range []map[string]bool{nil, {apiWrite: true}} {
			a := newOverdueApp(t, false)
			a.keepsEnded = apiWrite
			s := a.spec()
			tt.change(a, &s)
			r := checkOnly(s, only, false)
			if r.count(broken) > 0 || r.count(inconclusive) != 1 || !strings.Contains(r.String(), tt.want) || strings.Contains(r.String(), line) != (only == nil) ||
				only != nil && !slices.Equal(r.findings[0].routes, []string{apiWrite}) {
				t.Errorf("%s, only %v: want one INCONCLUSIVE, got:\n%s", name, only, r)
			}
		}
	}
}

// What the report lists: requests with a CSRF token, and routes that no actor of Sessions may use.
func TestOverdueLists(t *testing.T) {
	a := newOverdueApp(t, false)
	a.keepsEnded = apiName
	s := a.spec()
	q := s.Requests[apiName]
	q.Token = Token{From: "GET /form", Field: "csrf"}
	s.Requests[apiName] = q
	r := check(s)
	for _, want := range []string{
		"\nNot tried with a login that is over:\n  " + apiName + " after the logout: the request needs a CSRF token\n  " + apiName + " after Expire: the request needs a CSRF token\n",
		"\nNot tried with a login that is over, because no Actor in Sessions may use these:\n  " + usersNow + "\n",
	} {
		if r.count(broken) > 0 || !strings.Contains(r.String(), want) {
			t.Errorf("want no finding and %q, got:\n%s", want, r)
		}
	}
	if s.Sessions = nil; strings.Contains(check(s).String(), "with a login that is over") {
		t.Error("without Sessions, one line is enough")
	}
}

func init() {
	// A Proof names only the page with the check of its own, and not the logout.
	prove := func(token bool, route string) func(*testing.T) {
		return func(t *testing.T) {
			ProveRoutes(t, func(t *testing.T, off string) Spec {
				a := newOverdueApp(t, token)
				a.trace = &Trace{}
				switch off {
				case "own check":
					a.keepsEnded = route
				case "own check of the time":
					a.keepsExpired = route
				case "every end": // LoginCheck does not look either
					a.keepsLogin = true
				}
				return a.spec()
			}, Proof{Defence: "own check", Routes: []string{route}, Runs: []string{"own check"}}, Proof{Defence: "own check of the time", Routes: []string{route}, Runs: []string{"own check"}},
				Proof{Defence: "every end", Routes: []string{route}, Runs: []string{"end"}},
				Proof{Unproven: "not what this case is about", Routes: slices.DeleteFunc([]string{account, "GET /form", usersNow, readNote, setName, logout, apiMe, apiRead, apiWrite, apiName}, func(s string) bool { return s == route })})
		}
	}
	for kind, token := range bothKinds {
		for _, route := range []string{apiRead, apiWrite} {
			c := proofCases["no proofs"] // for its type
			c.run, c.green = prove(token, route), true
			c.want = []string{"\nGUARDED  own check:", afterLogout + "  " + route, "\nGUARDED  own check of the time:", afterExpire + "  " + route, "\nGUARDED  every end:"}
			c.not = []string{"UNGUARDED", "UNPROVEN"}
			proofCases["a login that is over, "+kind+", "+route] = c
		}
	}
}
