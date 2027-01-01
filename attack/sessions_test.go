package attack

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/route"
)

const (
	account  = "GET /account"
	logout   = "POST /logout"
	password = "POST /password"
	usersNow = "GET /admin/users"
	readNote = "GET /notes/{id}"
	setName  = "POST /profile"
)

// testTime replaces the clock of the package and of the applications below. Only sleep and the
// requests that take time move it, so that nothing depends on the computer.
type testTime struct {
	at    time.Time
	slept []time.Duration
	late  time.Duration // how much longer each sleep takes
}

func newTestTime(t *testing.T) *testTime {
	c := &testTime{at: time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)}
	wasNow, wasSleep := now, sleep
	t.Cleanup(func() { now, sleep = wasNow, wasSleep })
	now = func() time.Time { return c.at }
	sleep = func(d time.Duration) { c.at, c.slept = c.at.Add(d+c.late), append(c.slept, d) }
	return c
}

type loginUser struct {
	role     string
	disabled bool
	since    int64 // older tokens are refused, in seconds
}

// loginClaims is what a login knows: in the store of the application, or in the token.
type loginClaims struct {
	Sub  string `json:"sub"`
	Role string `json:"role"`
	Iat  int64  `json:"iat"`
}

// loginApp signs users in with a session cookie or with a JWT in Authorization. Without a fault, each
// login ends when it should.
type loginApp struct {
	route.Mux
	time     *testTime
	token    bool
	users    map[string]*loginUser
	sessions map[string]loginClaims
	ended    map[string]bool // tokens
	cached   map[string]cachedLogin
	notes    map[string][2]string // the owner and the text
	secrets  []string             // every cookie and token
	calls    []string             // requests and functions, in order
	names    map[string]string    // text of the profile
	cookie   string               // the name of the session cookie
	csrf     bool                 // logout and password need a token

	keepsLogin, ignoresDisabled, oldRole, keepsOthers bool // faults
	ignoresEnded                                      bool // one that only tokens can have
	anyNote                                           bool // a fault that has nothing to do with logins
	cache                                             time.Duration
	trace                                             *Trace

	answer func(r *http.Request) int // a status for some requests, before anything else
	slow   time.Duration             // of each request, before the application looks at the login
	lag    time.Duration             // the same, after it
}

type cachedLogin struct {
	claims loginClaims
	until  time.Time
}

func newLoginApp(t *testing.T, token bool) *loginApp {
	a := &loginApp{time: newTestTime(t), token: token, users: map[string]*loginUser{}, sessions: map[string]loginClaims{},
		ended: map[string]bool{}, cached: map[string]cachedLogin{}, notes: map[string][2]string{}, names: map[string]string{}, cookie: "session"}
	in := func(h func(http.ResponseWriter, *http.Request, loginClaims, string)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			secret := a.secretOf(r)
			who, ok := a.signedIn(secret)
			if !ok {
				http.Error(w, "please sign in", http.StatusUnauthorized)
				return
			}
			h(w, r, who, secret)
		}
	}
	a.HandleFunc(account, in(func(w http.ResponseWriter, _ *http.Request, who loginClaims, _ string) {
		_, _ = fmt.Fprintf(w, "%s@example.test %s", who.Sub, a.names[who.Sub])
	}))
	a.HandleFunc("GET /form", in(func(w http.ResponseWriter, _ *http.Request, _ loginClaims, secret string) {
		_, _ = fmt.Fprintf(w, `<input name="csrf" value="%s">`, mac(secret))
	}))
	checked := func(w http.ResponseWriter, r *http.Request, secret string) bool {
		if a.csrf && r.PostFormValue("csrf") != mac(secret) {
			http.Error(w, "no token", http.StatusForbidden)
			return false
		}
		return true
	}
	a.HandleFunc(logout, in(func(w http.ResponseWriter, r *http.Request, _ loginClaims, secret string) {
		if !checked(w, r, secret) {
			return
		}
		if !a.keepsLogin {
			delete(a.sessions, secret)
			a.ended[secret] = true
		} else {
			a.trace.Ran("end")
		}
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Security-Policy", "script-src 'unsafe-inline'") // the older checks would list this page
		w.Header().Set("Location", "/login")
		w.WriteHeader(http.StatusSeeOther)
		_, _ = io.WriteString(w, "<p>bye</p>")
	}))
	a.HandleFunc(password, in(func(w http.ResponseWriter, r *http.Request, who loginClaims, secret string) {
		if !checked(w, r, secret) {
			return
		}
		if a.keepsOthers {
			a.trace.Ran("others")
			return
		}
		a.users[who.Sub].since = a.time.at.Unix() // a token of the sender ends too
		for s, claims := range a.sessions {
			if claims.Sub == who.Sub && s != secret {
				delete(a.sessions, s)
			}
		}
	}))
	a.HandleFunc(usersNow, in(func(w http.ResponseWriter, _ *http.Request, who loginClaims, _ string) {
		if who.Role != "admin" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		_, _ = io.WriteString(w, "all users")
	}))
	a.HandleFunc(readNote, in(func(w http.ResponseWriter, r *http.Request, who loginClaims, _ string) {
		n, ok := a.notes[r.PathValue("id")]
		if !ok || n[0] != who.Sub && !a.anyNote {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, n[1])
	}))
	a.HandleFunc(setName, in(func(_ http.ResponseWriter, r *http.Request, who loginClaims, _ string) {
		a.names[who.Sub] = r.PostFormValue("name")
	}))
	return a
}

func mac(s string) string {
	h := hmac.New(sha256.New, []byte("key of the test"))
	_, _ = io.WriteString(h, s)
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

func (a *loginApp) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.time.at = a.time.at.Add(a.slow)
	a.calls = append(a.calls, r.Method+" "+r.URL.Path)
	w.Header().Set("Cache-Control", "no-store")
	if a.answer != nil {
		if status := a.answer(r); status != 0 {
			http.Error(w, "sorry", status)
			return
		}
	}
	http.NewCrossOriginProtection().Handler(&a.Mux).ServeHTTP(w, r)
	a.time.at = a.time.at.Add(a.lag)
}

func (a *loginApp) secretOf(r *http.Request) string {
	if a.token {
		s, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		return s
	}
	c, err := r.Cookie(a.cookie)
	if err != nil {
		return ""
	}
	return c.Value
}

func (a *loginApp) signedIn(secret string) (loginClaims, bool) {
	if c, ok := a.cached[secret]; ok && a.time.at.Before(c.until) {
		return c.claims, true
	}
	claims, ok := a.sessions[secret]
	if a.token {
		claims, ok = readJWT(secret)
		if a.ended[secret] && a.ignoresEnded {
			a.trace.Ran("list")
		}
		ok = ok && (!a.ended[secret] || a.ignoresEnded)
	}
	u := a.users[claims.Sub]
	if !ok || u == nil || a.token && claims.Iat < u.since {
		return claims, false
	}
	if u.disabled {
		if !a.ignoresDisabled {
			return claims, false
		}
		a.trace.Ran("active")
	}
	if !a.oldRole {
		claims.Role = u.role
	} else {
		a.trace.Ran("role")
	}
	if a.cache > 0 {
		a.cached[secret] = cachedLogin{claims, a.time.at.Add(a.cache)}
	}
	return claims, true
}

// start signs a user in. Two tokens of one second are the same.
func (a *loginApp) start(name string) string {
	claims := loginClaims{name, a.users[name].role, a.time.at.Unix()}
	secret := rand.Text()
	if a.token {
		b, _ := json.Marshal(claims)
		body := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + base64.RawURLEncoding.EncodeToString(b)
		secret = body + "." + mac(body)
	} else {
		a.sessions[secret] = claims
	}
	a.secrets = append(a.secrets, secret)
	return secret
}

func readJWT(token string) (claims loginClaims, ok bool) {
	at := strings.LastIndexByte(token, '.')
	if at < 0 || !hmac.Equal([]byte(mac(token[:at])), []byte(token[at+1:])) {
		return claims, false
	}
	_, body, _ := strings.Cut(token[:at], ".")
	b, err := base64.RawURLEncoding.DecodeString(body)
	return claims, err == nil && json.Unmarshal(b, &claims) == nil
}

func (a *loginApp) with(secret string) Auth {
	return func(r *http.Request) error {
		if a.token {
			r.Header.Set("Authorization", "Bearer "+secret)
		} else {
			r.AddCookie(&http.Cookie{Name: a.cookie, Value: secret})
		}
		return nil
	}
}

func (a *loginApp) actor(name, role string) Actor {
	a.users[name] = &loginUser{role: role}
	return Actor{Name: name, Role: role, Sees: name + "@example.test", Login: func() (Auth, error) { return a.with(a.start(name)), nil }}
}

// spec attacks everything that a login can end by. The entry is about root, who has a role.
func (a *loginApp) spec() Spec {
	return Spec{
		NotChecked: []NotChecked{{Headers, "not what these tests are about"}, {Cookies, "same"}},
		Target:     Handler(a), Routes: a.Routes(), LoginCheck: account, Trace: a.trace,
		Actors: []Actor{a.actor("anna", "user"), a.actor("ben", "user"), a.actor("root", "admin")},
		Rules: access.Rules{
			account: access.SignedIn, "GET /form": access.SignedIn, usersNow: access.Roles("admin"), readNote: access.Owner("note"), setName: access.SignedIn,
		},
		Requests: map[string]Request{setName: {Body: Form(url.Values{"name": {Marker}})}, usersNow: {Shows: "all users"}, "GET /form": {Shows: "csrf"}},
		Objects: map[string]Object{"note": {Missing: Params{"id": "0"}, Read: readNote, New: func(owner, marker string) (Params, error) {
			id := fmt.Sprint(len(a.notes) + 1)
			a.notes[id] = [2]string{owner, marker}
			return Params{"id": id}, nil
		}}},
		LeftOut: []LeftOut{{Routes: []string{logout, password}, Reason: "attacked through Sessions"}},
		Sessions: []Session{{Actor: "root", Logout: logout, EndOthers: password,
			NewUser: func(name string) (Actor, error) {
				a.calls = append(a.calls, "NewUser")
				u := a.actor(name, "admin")
				u.Name, u.User = "", name
				return u, nil
			},
			Disable: func(user string) error {
				a.calls = append(a.calls, "Disable")
				a.users[user].disabled = true
				return nil
			},
			TakeRole: func(user string) error {
				a.calls = append(a.calls, "TakeRole")
				a.users[user].role = "user"
				return nil
			},
		}},
	}
}

func (a *loginApp) count(call string) int {
	return len(slices.DeleteFunc(slices.Clone(a.calls), func(s string) bool { return s != call }))
}

// noSecrets fails if the report shows a cookie or a token.
func (a *loginApp) noSecrets(t *testing.T, r *report) {
	t.Helper()
	for _, s := range a.secrets {
		if strings.Contains(r.String(), s) {
			t.Errorf("the report shows a login:\n%s", r)
			return
		}
	}
}

var bothKinds = map[string]bool{"cookie": false, "token": true}

// sessionFaults are one fault for each attack, and the route that the finding belongs to.
var sessionFaults = map[string]struct {
	fault func(*loginApp)
	route string
}{
	afterLogout:   {func(a *loginApp) { a.keepsLogin = true }, logout},
	afterDisable:  {func(a *loginApp) { a.ignoresDisabled = true }, account},
	afterTakeRole: {func(a *loginApp) { a.oldRole = true }, usersNow},
	afterOthers:   {func(a *loginApp) { a.keepsOthers = true }, password},
}

func TestSessions(t *testing.T) {
	for kind, token := range bothKinds {
		a := newLoginApp(t, token)
		r := check(a.spec())
		if !r.green() || r.heldOn[logout] != 1 || r.heldOn[password] != 1 {
			t.Errorf("%s: want green, and both routes held once:\n%s", kind, r)
		}
		for call, want := range map[string]int{"POST /logout": 1, "POST /password": 1, "NewUser": 3, "Disable": 1, "TakeRole": 1} {
			if got := a.count(call); got != want {
				t.Errorf("%s: %s %d times, want %d", kind, call, got, want)
			}
		}
		a.noSecrets(t, r)

		for id, tt := range sessionFaults {
			a := newLoginApp(t, token)
			tt.fault(a)
			r := check(a.spec())
			wantRepair(t, r)
			if len(r.findings) != 1 || r.findings[0].id != id || r.findings[0].route != tt.route || !slices.Equal(r.findings[0].actors, []string{"root"}) {
				t.Errorf("%s: want only %s on %s for root, got:\n%s", kind, id, tt.route, r)
			}
			if !strings.Contains(r.String(), "BROKEN  "+id+"  "+tt.route+": "+attackByID(id).Title+" [CWE-613]\n") {
				t.Errorf("%s: %s has another text:\n%s", kind, id, r)
			}
			if strings.Contains(r.String(), "ghx") {
				t.Errorf("%s: the report shows the name of the new user:\n%s", kind, r)
			}
			a.noSecrets(t, r)
		}
	}
}

// What cannot be judged is INCONCLUSIVE, and never green.
func TestSessionsUndecided(t *testing.T) {
	const secret = "hunter2"
	failing := func(string) error { return errors.New(secret) }
	after := func(call, path string, status int) func(*loginApp, *Spec) {
		return func(a *loginApp, _ *Spec) {
			a.answer = func(r *http.Request) int {
				if r.URL.Path == path && slices.Contains(a.calls, call) {
					return status
				}
				return 0
			}
		}
	}
	at := func(path string, status int) func(*loginApp, *Spec) {
		return func(a *loginApp, _ *Spec) {
			a.answer = func(r *http.Request) int {
				if r.URL.Path == path {
					return status
				}
				return 0
			}
		}
	}
	user := func(change func(a *loginApp, u *Actor)) func(*loginApp, *Spec) {
		return func(a *loginApp, s *Spec) {
			create := s.Sessions[0].NewUser
			s.Sessions[0].NewUser = func(name string) (Actor, error) {
				u, err := create(name)
				change(a, &u)
				return u, err
			}
		}
	}
	noAnswer := func(call, path string) func(*loginApp, *Spec) {
		return func(a *loginApp, s *Spec) {
			do := s.Target.do
			s.Target.do = func(r *http.Request) exchange {
				if r.URL.Path == path && slices.Contains(a.calls, call) {
					return exchange{failed: networkProblem(context.DeadlineExceeded)}
				}
				return do(r)
			}
		}
	}
	type row struct {
		only   string // the field that is set
		change func(*loginApp, *Spec)
		want   string
		calls  int // of the function or the route
	}
	rows := map[string]row{}
	add := func(name, only string, change func(*loginApp, *Spec), want string, calls int) {
		rows[only+", "+name] = row{only, change, want, calls}
	}

	paths := map[string]string{"Logout": "/logout", "EndOthers": "/password"}
	for field, path := range paths {
		add("refused", field, at(path, 403), "was refused", 1)
		for _, status := range []int{500, 429} {
			add(fmt.Sprint(status), field, at(path, status), "ended in an error", 1)
			add(fmt.Sprintf("LoginCheck %d afterwards", status), field, after("POST "+path, "/account", status), "LoginCheck ended in an error", 1)
		}
		add("timeout", field, noAnswer("never", path), "", 0)
		add("LoginCheck without an answer afterwards", field, noAnswer("POST "+path, "/account"), "did not answer in time", 1)
		add("broken for everybody", field, after("POST "+path, "/account", 401), "the application is broken for everybody, so this shows nothing", 1)
		add("lacks Shows", field, func(_ *loginApp, s *Spec) { s.Requests["POST "+path] = Request{Shows: "done"} }, "lacks the text in Shows", 1)
		add("lacks a value", field, func(_ *loginApp, s *Spec) { s.Requests["POST "+path] = Request{Query: map[string]string{"id": "{id}"}} }, "nothing fills {id}", 0)
	}
	delete(rows, "Logout, timeout") // below, because it goes with a call
	delete(rows, "EndOthers, timeout")
	for field, path := range paths {
		add("timeout", field, func(a *loginApp, s *Spec) {
			do := s.Target.do
			s.Target.do = func(r *http.Request) exchange {
				out := do(r)
				if r.URL.Path == path {
					return exchange{failed: networkProblem(context.DeadlineExceeded)}
				}
				return out
			}
		}, "did not answer in time", 1)
	}
	for field, path := range map[string]string{"Disable": "/account", "TakeRole": "/admin/users"} {
		for _, status := range []int{500, 429} {
			add(fmt.Sprintf("%d afterwards", status), field, after(field, path, status), "ended in an error", 1)
		}
		add("no answer afterwards", field, noAnswer(field, path), "did not answer in time", 1)
		add("broken for everybody", field, after(field, path, 401), "the application is broken for everybody, so this shows nothing", 1)
	}
	add("error", "Disable", func(_ *loginApp, s *Spec) { s.Sessions[0].Disable = failing }, "Disable returned an error of type *errors.errorString; its text is withheld", 0)
	add("error", "TakeRole", func(_ *loginApp, s *Spec) { s.Sessions[0].TakeRole = failing }, "TakeRole returned an error of type *errors.errorString; its text is withheld", 0)
	add("panic", "Disable", func(_ *loginApp, s *Spec) { s.Sessions[0].Disable = func(string) error { panic(secret) } }, "panicked with a string; its text is withheld", 0)
	add("error", "Expire", func(_ *loginApp, s *Spec) { s.Sessions[0].NewUser, s.Sessions[0].Expire = nil, failing }, "Expire returned an error of type *errors.errorString; its text is withheld", 0)
	add("panic", "Expire", func(_ *loginApp, s *Spec) {
		s.Sessions[0].NewUser, s.Sessions[0].Expire = nil, func(string) error { panic(secret) }
	}, "panicked with a string; its text is withheld", 0)
	add("another role", "TakeRole", user(func(_ *loginApp, u *Actor) { u.Role = "user" }), "NewUser returned a user with another role", 0)
	add("no role", "TakeRole", user(func(_ *loginApp, u *Actor) { u.Role = "" }), "NewUser returned a user with another role", 0)
	add("no access before", "TakeRole", user(func(a *loginApp, u *Actor) { a.users[u.User].role = "user" }), "a page for the role did not open before TakeRole", 0)
	for _, field := range []string{"EndOthers", "Disable", "TakeRole"} {
		add("NewUser fails", field, func(_ *loginApp, s *Spec) {
			s.Sessions[0].NewUser = func(string) (Actor, error) { return Actor{}, fmt.Errorf("x: %w", errors.New(secret)) }
		}, "NewUser returned an error of type *fmt.wrapError, *errors.errorString; its text is withheld", 0)
		add("NewUser panics", field, func(_ *loginApp, s *Spec) { s.Sessions[0].NewUser = func(string) (Actor, error) { panic(secret) } }, "NewUser panicked with a string", 0)
		add("cannot sign in", field, user(func(_ *loginApp, u *Actor) { u.Login = func() (Auth, error) { return nil, errors.New(secret) } }), "a new user like root could not sign in", 0)
		add("no credentials", field, user(func(_ *loginApp, u *Actor) { u.Login = func() (Auth, error) { return nil, nil } }), "neither credentials nor an error", 0)
		add("Auth fails", field, user(func(_ *loginApp, u *Actor) {
			u.Login = func() (Auth, error) { return func(*http.Request) error { return errors.New(secret) }, nil }
		}), "Auth returned an error", 0)
		add("login is dead", field, user(func(a *loginApp, u *Actor) { u.Login = func() (Auth, error) { return a.with(rand.Text()), nil } }), "the login of a new user like root is not alive", 0)
		add("Sees is not there", field, user(func(_ *loginApp, u *Actor) { u.Sees = "somebody else" }), "the login of a new user like root is not alive", 0)
		add("Sees is for anybody", field, user(func(_ *loginApp, u *Actor) { u.Sees = "please" }), "an anonymous visitor sees the text in its Sees too", 0)
		add("no Sees", field, user(func(_ *loginApp, u *Actor) { u.Sees = "" }), "it has no Sees", 0)
		add("no Login", field, user(func(_ *loginApp, u *Actor) { u.Login = nil }), "it has no Login", 0)
		add("other LoginCheck", field, user(func(_ *loginApp, u *Actor) { u.LoginCheck = usersNow }), "its LoginCheck is not that of root", 0)
		add("a known User", field, user(func(_ *loginApp, u *Actor) { u.User = "ben" }), "NewUser returned a user that is not new", 0)
		add("a known Sees", field, user(func(_ *loginApp, u *Actor) { u.Sees = "ben@example.test" }), "NewUser returned a user that is not new", 0)
		add("works once", field, func(a *loginApp, s *Spec) {
			seen := map[string]int{}
			do := s.Target.do
			s.Target.do = func(r *http.Request) exchange {
				if c, _ := readJWT(a.secretOf(r)); r.URL.Path == "/account" && (strings.HasPrefix(c.Sub, "ghx") || strings.HasPrefix(a.sessions[a.secretOf(r)].Sub, "ghx")) {
					if seen[a.secretOf(r)]++; seen[a.secretOf(r)] > 1 {
						return exchange{status: 401, header: http.Header{}}
					}
				}
				return do(r)
			}
		}, "shows the text in Sees only once for the same login", 0)
	}

	for name, tt := range rows {
		for kind, token := range bothKinds {
			a := newLoginApp(t, token)
			s := a.spec()
			all := s.Sessions[0]
			one := Session{Actor: "root", NewUser: all.NewUser}
			call := tt.only
			switch tt.only {
			case "Logout":
				one.Logout, one.NewUser, call = all.Logout, nil, logout
			case "EndOthers":
				one.EndOthers, call = all.EndOthers, password
			case "Disable":
				one.Disable = all.Disable
			case "TakeRole":
				one.TakeRole = all.TakeRole
			}
			s.Sessions = []Session{one}
			tt.change(a, &s)
			r := check(s)
			if len(r.findings) != 1 || r.findings[0].verdict != inconclusive || !strings.Contains(r.String(), tt.want) {
				t.Errorf("%s, %s: want one INCONCLUSIVE with %q, got:\n%s", name, kind, tt.want, r)
			}
			if got := a.count(call); got != tt.calls {
				t.Errorf("%s, %s: %s was called %d times, want %d", name, kind, call, got, tt.calls)
			}
			if strings.Contains(r.String(), secret) {
				t.Errorf("%s, %s: the report shows the text of an error:\n%s", name, kind, r)
			}
			a.noSecrets(t, r)
		}
	}
}

// If two logins are the same, a logout would end those of the other attacks. So nothing is sent.
func TestSessionsSameLogin(t *testing.T) {
	random := func(name string) func(*http.Request) {
		return func(r *http.Request) { r.AddCookie(&http.Cookie{Name: name, Value: rand.Text()}) }
	}
	for name, tt := range map[string]struct {
		fixed bool // the login itself
		extra func() func(*http.Request)
		same  bool
	}{
		"new each time": {false, nil, false},
		"the same":      {true, nil, true},
		"the same, and a new cookie": {true, func() func(*http.Request) {
			c := rand.Text()
			return func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "csrf", Value: c}) }
		}, true},
		"the same, and a changing one": {true, func() func(*http.Request) { return random("trace") }, true},
		"new, and a fixed cookie": {false, func() func(*http.Request) {
			return func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "theme", Value: "dark"}) }
		}, false},
		"new, and a changing one": {false, func() func(*http.Request) { return random("trace") }, false},
	} {
		for kind, token := range bothKinds {
			a := newLoginApp(t, token)
			wrap := func(who *Actor) {
				login := who.Login
				var first Auth
				who.Login = func() (Auth, error) {
					auth, err := login()
					if tt.fixed {
						if first == nil {
							first = auth
						}
						auth = first
					}
					if tt.extra == nil {
						return auth, err
					}
					more := tt.extra()
					return func(r *http.Request) error { more(r); return auth(r) }, err
				}
			}
			s := a.spec()
			wrap(&s.Actors[2])
			create := s.Sessions[0].NewUser
			s.Sessions[0].NewUser = func(name string) (Actor, error) { u, err := create(name); wrap(&u); return u, err }
			r := check(s)
			sent := []int{a.count(logout), a.count(password)}
			if !tt.same {
				if !r.green() || !slices.Equal(sent, []int{1, 1}) {
					t.Errorf("%s, %s: want green, sent %v:\n%s", name, kind, sent, r)
				}
				continue
			}
			if !slices.Equal(sent, []int{0, 0}) || len(r.findings) != 2 || r.count(inconclusive) != 2 ||
				!strings.Contains(r.String(), "INCONCLUSIVE  "+logout+": two logins of root are the same\n") ||
				!strings.Contains(r.String(), "INCONCLUSIVE  "+password+": two logins of a new user like root are the same\n") {
				t.Errorf("%s, %s: want both INCONCLUSIVE, sent %v:\n%s", name, kind, sent, r)
			}
		}
	}
}

// The new user is really somebody else who takes part. None of the functions may touch that account.
func TestSessionsNewUserIsKnown(t *testing.T) {
	for kind, token := range bothKinds {
		a := newLoginApp(t, token)
		s := a.spec()
		shared := a.start("ben")
		s.Actors[1].Login = func() (Auth, error) { return a.with(shared), nil }
		s.Sessions[0].Logout = ""
		s.Sessions[0].NewUser = func(name string) (Actor, error) {
			// Sees is on the page of ben too, but has another text than his.
			return Actor{Name: name, Role: "admin", Sees: "ben@example", Login: func() (Auth, error) { return a.with(shared), nil }}, nil
		}
		r := check(s)
		for _, call := range []string{password, "Disable", "TakeRole"} {
			if a.count(call) != 0 {
				t.Errorf("%s: %s was called for the login of ben", kind, call)
			}
		}
		if len(r.findings) != 3 || r.count(inconclusive) != 3 || strings.Count(r.String(), "the login of a new user like root is that of ben") != 3 {
			t.Errorf("%s: want three INCONCLUSIVE, got:\n%s", kind, r)
		}
	}
}

// Two tokens of one second are the same, byte by byte. That is no fixed token, and a token of the
// second of the logout is no login that lives on.
func TestSessionsTokensOfOneSecond(t *testing.T) {
	a := newLoginApp(t, true)
	a.users["anna"] = &loginUser{}
	if first, second := a.start("anna"), a.start("anna"); first != second {
		t.Fatal("the tokens differ, so this test shows nothing")
	}
	r := check(a.spec())
	if !r.green() || a.count(logout) != 1 || a.count(password) != 1 {
		t.Errorf("want green, and both sent:\n%s", r)
	}
	if len(a.time.slept) == 0 {
		t.Error("nothing waited for the next second")
	}
	// Only two of the attacks have two logins, and each of the four waits until its login is old enough.
	if n := len(a.time.slept); n > 8 {
		t.Errorf("slept %d times: %v", n, a.time.slept)
	}
}

// checkAndCut is check. The calls are then only those before the invented sessions, which come after everything.
func checkAndCut(s Spec, calls *[]string) *report {
	defer func(f func(*report)) { beforeInvented = f }(beforeInvented)
	at := 0
	beforeInvented = func(*report) { at = len(*calls) }
	r := check(s)
	*calls = (*calls)[:at]
	return r
}

// The attacks on logins come after everything else, in their own order, and change no other verdict.
func TestSessionsRunLast(t *testing.T) {
	for kind, token := range bothKinds {
		for name, change := range map[string]func(*loginApp, *Spec){
			"green":        func(*loginApp, *Spec) {},
			"another hole": func(a *loginApp, _ *Spec) { a.anyNote = true },
			"every login fault": func(a *loginApp, _ *Spec) {
				a.keepsLogin, a.ignoresDisabled, a.oldRole, a.keepsOthers = true, true, true, true
			},
			"with an Extra, and logout attacked too": func(_ *loginApp, s *Spec) {
				s.Requests[setName] = Request{Body: Form(url.Values{"name": {Marker}}), Extra: []Extra{{Field: "role", Value: "admin", Read: account, Shows: "Role: admin"}}}
				s.LeftOut = []LeftOut{{Routes: []string{password}, Reason: "attacked through Sessions"}}
				s.Rules[logout] = access.SignedIn
			},
			"one session for each user": func(a *loginApp, s *Spec) {
				s.Sessions[0].EndOthers = ""
				s.LeftOut = []LeftOut{{Routes: []string{logout, password}, Reason: "x"}}
				for i := range s.Actors {
					login, name := s.Actors[i].Login, s.Actors[i].Name
					s.Actors[i].Login = func() (Auth, error) {
						for k, c := range a.sessions {
							if c.Sub == name {
								delete(a.sessions, k)
							}
						}
						return login()
					}
				}
			},
		} {
			run := func(with bool) (*loginApp, *report) {
				a := newLoginApp(t, token)
				s := a.spec()
				change(a, &s)
				if !with {
					s.Sessions = nil
				}
				return a, checkAndCut(s, &a.calls)
			}
			a, with := run(true)
			b, without := run(false)
			// Everything that is sent without Sessions is sent first, in the same order.
			if len(a.calls) <= len(b.calls) || !slices.Equal(a.calls[:len(b.calls)], b.calls) {
				t.Errorf("%s, %s: the other attacks sent something else, or later", name, kind)
				continue
			}
			var order []string
			for _, c := range a.calls[len(b.calls):] {
				if slices.Contains([]string{password, "Disable", "TakeRole", logout}, c) {
					order = append(order, c)
				}
			}
			want := []string{password, "Disable", "TakeRole", logout}
			if name == "one session for each user" {
				want = want[1:]
			}
			if !slices.Equal(order, want) {
				t.Errorf("%s, %s: the order is %q", name, kind, order)
			}
			old := func(r *report) []string {
				var out []string
				for _, f := range r.findings {
					if !strings.HasPrefix(f.id, "GHX-SESSION") {
						out = append(out, fmt.Sprintf("%s %s %v %v %s", f.short(), f.verdict, f.actors, f.statuses, f.evidence))
					}
				}
				return out
			}
			if !slices.Equal(old(with), old(without)) {
				t.Errorf("%s, %s: other findings with Sessions:\n%s\nand without:\n%s", name, kind, with, without)
			}
			more := 1 // the login that the logout ended
			if name == "every login fault" {
				more = 0
			}
			for _, p := range []string{"GET /form", readNote, setName} {
				if without.heldOn[p] == 0 {
					more = 0 // nobody got in, because logout was attacked, too
				}
				if with.heldOn[p] != without.heldOn[p]+more {
					t.Errorf("%s, %s: %s held %d times with Sessions, and %d without", name, kind, p, with.heldOn[p], without.heldOn[p])
				}
			}
			if !slices.Equal(with.statusOnly, without.statusOnly) || !slices.Equal(with.cookieUnseen, without.cookieUnseen) || !slices.Equal(with.inlineScripts, without.inlineScripts) {
				t.Errorf("%s, %s: other lists:\n%s\nand without:\n%s", name, kind, with, without)
			}
		}
	}
}

// Two entries: the logouts come after all attacks with a user of their own.
func TestSessionsSeveralEntries(t *testing.T) {
	a := newLoginApp(t, false)
	s := a.spec()
	second := s.Sessions[0]
	second.Actor, second.TakeRole = "anna", nil
	create := second.NewUser
	second.NewUser = func(name string) (Actor, error) {
		u, err := create(name)
		u.Role, a.users[name].role = "user", "user"
		return u, err
	}
	s.Sessions = append(s.Sessions, second)
	r := check(s)
	var order []string
	for _, c := range a.calls {
		if slices.Contains([]string{password, "Disable", "TakeRole", logout}, c) {
			order = append(order, c)
		}
	}
	if !r.green() || !slices.Equal(order, []string{password, password, "Disable", "Disable", "TakeRole", logout, logout}) {
		t.Errorf("want green, the order is %q:\n%s", order, r)
	}
}

func TestSessionsWithin(t *testing.T) {
	const within = 20 * time.Second
	for name, tt := range map[string]struct {
		cache, within, late, slow time.Duration // see testTime and loginApp
		broken                    bool
		want                      string
	}{
		"no cache":                       {0, within, 0, 0, false, ""},
		"cached, not allowed":            {5 * time.Second, 0, 0, 0, true, ""},
		"cached for a second":            {time.Second, 0, 0, 0, true, ""},
		"ends in time":                   {12 * time.Second, within, 0, 0, false, "Within allows 20s"},
		"ends just in time":              {within, within, 0, 0, false, "and was refused after 20s. Within allows 20s"},
		"ends in time, slow computer":    {12 * time.Second, within, 3 * time.Second, 200 * time.Millisecond, false, "Within allows 20s"},
		"ends in time, one long pause":   {19 * time.Second, within, 30 * time.Second, 0, false, "Within allows 20s"},
		"ends too late":                  {40 * time.Second, within, 0, 0, true, "later than Within allows, which is 20s"},
		"ends a little too late":         {within + 200*time.Millisecond, within, 0, 0, true, ""},
		"ends too late, slow computer":   {40 * time.Second, within, 3 * time.Second, 200 * time.Millisecond, true, ""},
		"never ends":                     {1000 * time.Hour, within, 0, 0, true, "later than Within allows"},
		"never ends, the longest Within": {1000 * time.Hour, time.Minute, 0, 0, true, "which is 1m0s"},
	} {
		for kind, token := range bothKinds {
			for _, only := range []string{"Logout", "EndOthers", "Disable", "TakeRole"} {
				a := newLoginApp(t, token)
				s := a.spec()
				one := &s.Sessions[0]
				one.Within = tt.within
				var id string
				switch only {
				case "Logout":
					id, one.EndOthers, one.Disable, one.TakeRole, one.NewUser = afterLogout, "", nil, nil, nil
				case "EndOthers":
					id, one.Logout, one.Disable, one.TakeRole = afterOthers, "", nil, nil
				case "Disable":
					id, one.Logout, one.EndOthers, one.TakeRole = afterDisable, "", "", nil
				case "TakeRole":
					id, one.Logout, one.EndOthers, one.Disable = afterTakeRole, "", "", nil
				}
				// Before the action, nothing is cached for longer than now. So the login was last read just before.
				a.cache, a.slow = tt.cache, tt.slow
				a.time.late = tt.late
				r := check(s)
				if tt.broken != (len(r.findings) == 1 && r.findings[0].id == id) || !tt.broken && !r.green() || !strings.Contains(r.String(), tt.want) {
					t.Errorf("%s, %s, %s: got\n%s", name, kind, only, r)
				}
				if lived := strings.Contains(r.String(), "These did not end at once, but in time:\n"); lived != (!tt.broken && tt.cache > 0) {
					t.Errorf("%s, %s, %s: the time is listed: %t\n%s", name, kind, only, lived, r)
				}
				if n := len(a.time.slept); n > 40 {
					t.Errorf("%s, %s, %s: %d pauses", name, kind, only, n)
				}
			}
		}
	}
}

// A request that began in time and was answered after the limit says nothing about the limit. Whatever
// the time of the application, nothing is broken that ended within the limit.
func TestSessionsWithinSlowAnswer(t *testing.T) {
	const within = 20 * time.Second
	verdicts := map[bool]int{}
	for seconds := range 100 {
		a := newLoginApp(t, false)
		s := a.spec()
		s.Sessions = []Session{{Actor: "root", Logout: logout, Within: within}}
		a.cache, a.lag = time.Duration(seconds)*time.Second, 7*time.Second
		var ended, dead time.Time
		do := s.Target.do
		s.Target.do = func(r *http.Request) exchange {
			out := do(r)
			if r.URL.Path == "/logout" {
				ended, dead = a.time.at, a.cached[a.secretOf(r)].until
			}
			return out
		}
		r := check(s)
		isBroken := r.count(broken) == 1
		verdicts[isBroken]++
		if len(r.findings) != r.count(broken) || isBroken && dead.Sub(ended) <= within {
			t.Errorf("cached for %ds, the login lived for %s after the logout:\n%s", seconds, dead.Sub(ended), r)
		}
	}
	if verdicts[true] == 0 || verdicts[false] == 0 {
		t.Errorf("only one verdict: %v", verdicts)
	}
}

// The older checks on headers and cookies do not look at the answers to a login that ended.
func TestSessionsAnswersAreNotObserved(t *testing.T) {
	for _, with := range []bool{false, true} {
		a := newLoginApp(t, false)
		s := a.spec()
		s.NotChecked = nil
		seen := map[string]bool{}
		do := s.Target.do
		s.Target.do = func(r *http.Request) exchange {
			secret := a.secretOf(r)
			_, ok := a.signedIn(secret)
			if ok {
				seen[secret] = true
			} else if seen[secret] {
				return exchange{status: 401, header: http.Header{"Content-Type": {"text/html"}, "Set-Cookie": {"session=x"}, "Content-Security-Policy": {"script-src 'unsafe-inline'"}}, body: "<p>signed out</p>"}
			}
			out := do(r)
			for k, v := range map[string]string{"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'", "Referrer-Policy": "no-referrer"} {
				out.header.Set(k, v)
			}
			return out
		}
		if !with {
			s.Sessions = nil
		}
		if r := check(s); !r.green() || len(r.inlineScripts) > 0 {
			t.Errorf("with Sessions %t: want green, got\n%s", with, r)
		}
	}
}

// A fixed key next to a part that each request must have, and that is always another one. The key
// alone does not log in, but the login is still the same.
func TestSessionsSameKeyWithNonce(t *testing.T) {
	a := newLoginApp(t, false)
	s := a.spec()
	do := s.Target.do
	s.Target.do = func(r *http.Request) exchange {
		if r.Header.Get("X-Nonce") == "" {
			r.Header.Del("Cookie")
		}
		return do(r)
	}
	nonced := func(u *Actor, fixed bool) {
		login := u.Login
		var first Auth
		u.Login = func() (Auth, error) {
			auth, err := login()
			if fixed && first != nil {
				auth = first
			}
			first = auth
			return func(r *http.Request) error { r.Header.Set("X-Nonce", rand.Text()); return auth(r) }, err
		}
	}
	for i := range s.Actors {
		nonced(&s.Actors[i], s.Actors[i].Name == "root")
	}
	s.Sessions = []Session{{Actor: "root", Logout: logout}}
	wantOnly(t, s, inconclusive, "two logins of root are the same")
	if a.count(logout) != 0 {
		t.Error("the logout was sent")
	}
	s.Sessions[0].Actor = "anna"
	wantGreen(t, s)
}

// An application that stores the time of a change in seconds takes a login of the same second for a
// later one. The login of an attack is older, so that is no finding.
func TestSessionsOlderThanTheChange(t *testing.T) {
	a := newLoginApp(t, true)
	s := a.spec()
	s.Sessions[0].Disable = func(user string) error { a.users[user].since = a.time.at.Unix(); return nil }
	wantGreen(t, s)
}

// ProveRoutes attacks only the routes of a proof. Attacks on logins of other routes do not run.
func TestSessionsOnly(t *testing.T) {
	// A page needs the logout, too: the login that it ended is then sent to the page.
	for route, want := range map[string][]string{logout: {logout}, password: {password}, account: {"Disable", logout}, usersNow: {"TakeRole", logout}, readNote: {logout}} {
		a := newLoginApp(t, false)
		checkOnly(a.spec(), map[string]bool{route: true}, false)
		for _, call := range []string{logout, password, "Disable", "TakeRole"} {
			if got := a.count(call); got != map[bool]int{true: 1}[slices.Contains(want, call)] {
				t.Errorf("%s: %s was called %d times", route, call, got)
			}
		}
	}
}

func TestSessionsInvalid(t *testing.T) {
	for name, tt := range map[string]struct {
		change func(*Session)
		want   string
	}{
		"unknown actor":   {func(s *Session) { s.Actor = "nobody" }, "Actor names an unknown actor"},
		"no method":       {func(s *Session) { s.Logout = "/logout" }, "Logout must be a method and a path"},
		"unknown logout":  {func(s *Session) { s.Logout = "GET /logout" }, "Logout names a route that Routes does not list: GET /logout"},
		"unknown route":   {func(s *Session) { s.EndOthers = "POST /passwort" }, "EndOthers names a route that Routes does not list"},
		"no NewUser":      {func(s *Session) { s.NewUser = nil }, "EndOthers, Disable and TakeRole need NewUser"},
		"useless NewUser": {func(s *Session) { s.EndOthers, s.Disable, s.TakeRole = "", nil, nil }, "NewUser is not used without"},
		"negative Within": {func(s *Session) { s.Within = -1 }, "Within must be between 0 and one minute"},
		"long Within":     {func(s *Session) { s.Within = time.Minute + 1 }, "Within must be between 0 and one minute"},
	} {
		a := newLoginApp(t, false)
		s := a.spec()
		tt.change(&s.Sessions[0])
		r := check(s)
		if len(r.findings) != 1 || !strings.Contains(r.String(), "the spec is incomplete: bad Sessions number 1") || !strings.Contains(r.String(), tt.want) || len(a.calls) > 0 {
			t.Errorf("%s: %d calls, got\n%s", name, len(a.calls), r)
		}
	}
	a := newLoginApp(t, false)
	s := a.spec()
	s.Sessions = append(s.Sessions, Session{Actor: "root", Logout: logout})
	wantOnly(t, s, inconclusive, "bad Sessions number 2")
	s.Actors[2].Role = ""
	s.Sessions = s.Sessions[:1]
	wantOnly(t, s, inconclusive, "TakeRole needs an Actor with a Role")
}

// A form with a CSRF token, and a page that gives the login another cookie.
func TestSessionsWithToken(t *testing.T) {
	for kind, token := range bothKinds {
		for id, tt := range sessionFaults {
			for _, faulty := range []bool{false, true} {
				a := newLoginApp(t, token)
				a.csrf = true
				if faulty {
					tt.fault(a)
				}
				s := a.spec()
				q := Request{Token: Token{From: "GET /form", Field: "csrf"}}
				s.Requests[logout], s.Requests[password] = q, q
				if r := check(s); faulty != (len(r.findings) == 1 && r.findings[0].id == id) || !faulty && !r.green() {
					t.Errorf("%s, %s, faulty %t: got\n%s", kind, id, faulty, r)
				}
			}
		}
		a := newLoginApp(t, token)
		a.csrf = true
		if r := check(a.spec()); r.count(inconclusive) != 2 || strings.Count(r.String(), "was refused") != 2 {
			t.Errorf("%s: without a token, both are refused:\n%s", kind, r)
		}
	}

	// The form page starts a new session and forgets the old one, or does not know its own.
	for name, tt := range map[string]struct {
		works, keeps bool
		want         string
	}{
		"moved":         {true, false, ""},
		"moved, broken": {true, true, "BROKEN  GHX-SESSION-01"},
		"destroyed":     {false, false, "the page with the CSRF token ended the login"},
	} {
		a := newLoginApp(t, false)
		a.csrf, a.keepsLogin = true, tt.keeps
		s := a.spec()
		s.Requests[logout] = Request{Token: Token{From: "GET /form", Field: "csrf"}}
		s.Sessions[0].EndOthers = ""
		given := map[string]bool{} // by this page
		s.Target.do = func(inner func(*http.Request) exchange) func(*http.Request) exchange {
			return func(r *http.Request) exchange {
				if r.URL.Path != "/form" || a.sessions[a.secretOf(r)].Sub != "root" || !slices.Contains(a.calls, "TakeRole") {
					return inner(r)
				}
				old := a.secretOf(r)
				claims := a.sessions[old]
				delete(a.sessions, old)
				fresh := rand.Text()
				if tt.works || !given[old] {
					a.sessions[fresh], given[fresh] = claims, true
				}
				return exchange{status: 200, header: http.Header{"Set-Cookie": {"session=" + fresh}}, body: `<input name="csrf" value="` + mac(fresh) + `">`}
			}
		}(s.Target.do)
		r := check(s)
		if tt.want == "" && !r.green() || !strings.Contains(r.String(), tt.want) || tt.want != "" && len(r.findings) != 1 {
			t.Errorf("%s: want %q, got\n%s", name, tt.want, r)
		}
		// The login that is logged out was not on this page before, and the report says so.
		if line := "GET /form after the logout: this page ended the login, or replaced it"; strings.Contains(r.String(), line) != (name == "moved") {
			t.Errorf("%s: want the line %q only if the routes were tried, got\n%s", name, line, r)
		}
	}
}

// With one login for each user, the second one ends the first. That is no other login that could end.
func TestSessionsOneForEachUser(t *testing.T) {
	a := newLoginApp(t, false)
	s := a.spec()
	create := s.Sessions[0].NewUser
	s.Sessions[0].NewUser = func(name string) (Actor, error) {
		u, err := create(name)
		login := u.Login
		u.Login = func() (Auth, error) {
			for k, c := range a.sessions {
				if c.Sub == name {
					delete(a.sessions, k)
				}
			}
			return login()
		}
		return u, err
	}
	wantOnly(t, s, inconclusive, "If a user can have only one, leave EndOthers empty")
	if a.count(password) != 0 {
		t.Error("the password was changed")
	}
}

// Pages for a role: which are asked, and how to tell a page from a friendly refusal.
func TestSessionsRolePages(t *testing.T) {
	page := func(a *loginApp, pattern string, h func(who loginClaims) (int, string)) {
		a.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			who, ok := a.signedIn(a.secretOf(r))
			status, text := http.StatusUnauthorized, ""
			if ok {
				status, text = h(who)
			}
			w.WriteHeader(status)
			_, _ = io.WriteString(w, text)
		})
	}
	const second = "GET /admin/log"
	build := func(h func(who loginClaims) (int, string), rule access.Rule, shows string) (*loginApp, Spec) {
		a := newLoginApp(t, false)
		page(a, second, h)
		s := a.spec()
		s.Rules[second] = rule
		s.Requests[second] = Request{Shows: shows}
		s.Sessions[0].EndOthers, s.Sessions[0].Disable, s.Sessions[0].Logout = "", nil, ""
		return a, s
	}
	admins := access.Roles("admin")
	right := func(who loginClaims) (int, string) {
		if who.Role != "admin" {
			return http.StatusForbidden, ""
		}
		return http.StatusOK, "log " + newMarker()
	}
	// It remembers who came as an administrator once.
	remembers := func() func(loginClaims) (int, string) {
		known := map[string]bool{}
		return func(who loginClaims) (int, string) {
			if who.Role == "admin" {
				known[who.Sub] = true
			}
			if !known[who.Sub] {
				return http.StatusForbidden, ""
			}
			return http.StatusOK, "log " + newMarker()
		}
	}

	_, s := build(right, admins, "")
	wantGreen(t, s)
	for _, shows := range []string{"", "log"} {
		_, s = build(remembers(), admins, shows)
		wantOnly(t, s, broken, afterTakeRole+"  "+second)
	}
	// After TakeRole, a friendly page. Without Refusals, nobody can tell. The ordinary attack cannot either.
	friendly := func(who loginClaims) (int, string) {
		if who.Role != "admin" {
			return http.StatusOK, "sorry, only for administrators"
		}
		return http.StatusOK, "log"
	}
	_, s = build(friendly, admins, "")
	if r := check(s); r.count(broken) != 0 || !strings.Contains(r.String(), "cannot tell whether a role that was taken away still opens a page") {
		t.Errorf("got\n%s", r)
	}
	s.Refusals = func(string) []Refusal { return []Refusal{{Body: "sorry, only for administrators"}} }
	wantGreen(t, s)
	// The same with Shows: the text is missing, but that is no known refusal.
	_, s = build(friendly, admins, "log")
	if r := check(s); r.count(broken) != 0 || r.count(inconclusive) != 2 || !strings.Contains(r.String(), "lacks the text in Shows; if this page turns somebody away, name it in Spec.Refusals") {
		t.Errorf("got\n%s", r)
	}
	s.Refusals = func(string) []Refusal { return []Refusal{{Body: "sorry, only for administrators"}} }
	wantGreen(t, s)

	// Another role may open it too, so losing this one proves nothing.
	a, s := build(func(loginClaims) (int, string) { return http.StatusOK, "log" }, access.Roles("admin", "user"), "")
	if r := check(s); strings.Contains(r.String(), afterTakeRole) || r.heldOn[second] != check(func() Spec { s := s; s.Sessions = nil; return s }()).heldOn[second] {
		t.Errorf("a page for two roles counts:\n%s", r)
	}
	// No page is for this role alone: nobody is created, and the report says so.
	a.calls = nil
	delete(s.Rules, usersNow)
	delete(s.Requests, usersNow)
	s.LeftOut = append(s.LeftOut, LeftOut{Routes: []string{usersNow}, Reason: "x"})
	r := check(s)
	if a.count("NewUser")+a.count("TakeRole") != 0 || !strings.Contains(r.String(), "\nNot checked whether a role that was taken away still works, because no GET\nroute without an object is for this role alone:\n  admin\n") {
		t.Errorf("want nothing called, and a line:\n%s", r)
	}
}

// tokenAt returns the n-th token of a row. The first two begin with the same letter, which is another one in
// each row, as chance does it now and then. The later ones begin with any letter.
func tokenAt(row, n int) string {
	letter := row
	if n > 1 {
		letter += n
	}
	return string(rune('a'+letter%26)) + mac(fmt.Sprint("token ", row, " ", n))[:12]
}

// What changes by chance on a page for a role does not decide. Each answer to the new user is given here,
// so that the unlikely ones come in every run.
func TestSessionsRolePageByChance(t *testing.T) {
	const second = "GET /admin/log"
	type answers = func(n int) string // the n-th, from 0; "" is a refusal
	always := func(s string) answers { return func(int) string { return s } }
	// words gives these texts, and then the same ones again in another order.
	words := func(first ...string) answers {
		return func(n int) string {
			if n < len(first) {
				return "log " + first[n]
			}
			return "log " + first[(n+n/3)%len(first)]
		}
	}
	tokens := func(row int, text string) answers {
		return func(n int) string { return text + " " + tokenAt(row, n) }
	}
	until := func(end int, f answers, then string) answers {
		return func(n int) string {
			if n >= end {
				return then
			}
			return f(n)
		}
	}
	const all, least = roleAnswers, surely
	for name, tt := range map[string]struct {
		before, after answers
		want          verdict
		asked, again  int // before and after TakeRole
	}{
		"nothing changes":                     {always("log"), always("log"), broken, all, 2},
		"two tokens begin alike on each side": {tokens(0, "log"), tokens(3, "log"), broken, all, least},
		"one of two texts, the same at first": {words("x", "x", "x", "y"), words("x", "y", "y"), broken, all, least},
		"and another one the same afterwards": {words("x", "x", "x", "y"), words("y", "y", "y", "x"), broken, all, least},
		"the same one for long afterwards":    {words("x", "y"), until(least+3, always("log x"), "log y"), broken, all, least + 4},
		"a token and one of two texts": {func(n int) string { return tokens(0, "log")(n) + words("x", "x", "y")(n) },
			func(n int) string { return tokens(3, "log")(n) + words("y", "y", "x")(n) }, broken, all, least},
		"a counter": {func(n int) string { return fmt.Sprint("log ", 5+n) }, func(n int) string { return fmt.Sprint("log ", 5+all+n) }, broken, all, least},

		"a friendly page":                        {always("log"), always("sorry"), inconclusive, all, 1},
		"a friendly page with a token":           {tokens(0, "log"), tokens(3, "sorry"), inconclusive, all, 1},
		"a friendly page with one of two texts":  {words("x", "y"), words("no", "sorry"), inconclusive, all, all},
		"other texts, once the same":             {words("x", "y"), words("no", "no", "sorry"), inconclusive, all, all},
		"a token, and then one of two texts":     {tokens(0, "log"), words("no", "sorry"), inconclusive, all, all},
		"one of two texts, and then a token":     {words("x", "y"), tokens(3, "log"), inconclusive, all, all},
		"a text that changed, and then does not": {words("x", "y"), always("log x"), inconclusive, all, all},
		"a text that changes only afterwards":    {always("log x"), words("x", "y"), inconclusive, all, 2},
		"a clock that has moved on":              {always("log 12:00"), always("log 12:01"), inconclusive, all, 1},
		"a clock that moves on both sides": {func(n int) string { return fmt.Sprint("log 12:0", n/20) },
			func(n int) string { return fmt.Sprint("log 12:0", 2+n/10) }, inconclusive, all, all},
		"another length each time": {func(n int) string { return "log" + strings.Repeat(" x", n%2) }, always("log"), inconclusive, 2, 1},

		"a refusal":                         {tokens(0, "log"), always(""), held, all, 1},
		"a refusal after some more answers": {tokens(0, "log"), until(5, tokens(3, "log"), ""), held, all, 6},
		"and one that the Spec knows":       {tokens(0, "log"), until(5, tokens(3, "log"), "only for administrators"), held, all, 6},
		"a refusal that the Spec knows":     {tokens(0, "log"), always("only for administrators"), held, all, 1},
	} {
		a := newLoginApp(t, false)
		var asked [2]int
		a.HandleFunc(second, func(w http.ResponseWriter, r *http.Request) {
			who, ok := a.signedIn(a.secretOf(r))
			text := ""
			switch {
			case ok && strings.HasPrefix(who.Sub, "ghx"):
				side := min(a.count("TakeRole"), 1)
				text = []answers{tt.before, tt.after}[side](asked[side])
				asked[side]++
			case ok && who.Role == "admin":
				text = "log"
			}
			if text == "" {
				w.WriteHeader(http.StatusForbidden)
			}
			_, _ = io.WriteString(w, text)
		})
		s := a.spec()
		s.Rules[second] = access.Roles("admin")
		s.Sessions[0].EndOthers, s.Sessions[0].Disable, s.Sessions[0].Logout = "", nil, ""
		s.Refusals = func(string) []Refusal { return []Refusal{{Body: "only for administrators"}} }
		r := check(s)
		if tt.want == held && !r.green() || tt.want != held && (len(r.findings) != 1 || r.findings[0].verdict != tt.want || r.findings[0].route != second) {
			t.Errorf("%s: want the verdict %v, got\n%s", name, tt.want, r)
		}
		if tt.want == inconclusive && !strings.Contains(r.String(), cannotTellRole) {
			t.Errorf("%s: got\n%s", name, r)
		}
		if asked != [2]int{tt.asked, tt.again} {
			t.Errorf("%s: the page was opened %d times before and after TakeRole, want %d and %d", name, asked, tt.asked, tt.again)
		}
		// Not every answer is compared with that to a visitor, which would be another request each time.
		calls := a.calls[slices.Index(a.calls, "NewUser"):slices.Index(a.calls, "TakeRole")]
		if n := len(slices.DeleteFunc(slices.Clone(calls), func(s string) bool { return s != account })); n > 10 {
			t.Errorf("%s: LoginCheck was opened %d times before TakeRole", name, n)
		}

		// With Shows, two answers before and one after it are enough.
		if !strings.HasPrefix(tt.after(0), "log") {
			continue
		}
		asked, a.calls = [2]int{}, nil
		s.Requests[second] = Request{Shows: "log"}
		if r := check(s); len(r.findings) != 1 || r.findings[0].verdict != broken || asked != [2]int{2, 1} {
			t.Errorf("%s, with Shows: opened %d times, got\n%s", name, asked, r)
		}
	}
}

// After TakeRole, somebody who still has the role must get in, or the application is broken for everybody. A
// page that the Spec knows as a refusal is no success.
func TestSessionsRolePageForNobody(t *testing.T) {
	const second = "GET /admin/log"
	a := newLoginApp(t, false)
	a.HandleFunc(second, func(w http.ResponseWriter, r *http.Request) {
		if who, ok := a.signedIn(a.secretOf(r)); !ok || who.Role != "admin" || a.count("TakeRole") > 0 {
			_, _ = io.WriteString(w, "only for administrators")
			return
		}
		_, _ = io.WriteString(w, "log")
	})
	s := a.spec()
	s.Rules[second] = access.Roles("admin")
	s.Refusals = func(string) []Refusal { return []Refusal{{Body: "only for administrators"}} }
	wantOnly(t, s, inconclusive, "nobody gets in after TakeRole")
}

// Which rules make a page one for a role. What must not be opened would end a login, or needs an object.
func TestSessionsRoutesOfRole(t *testing.T) {
	const list, all, bye = "GET /admin/notes", "GET /everything", "GET /bye"
	for name, tt := range map[string]struct {
		route  string
		rule   access.Rule
		change func(*loginApp, *Spec)
		opened bool
	}{
		"plain":           {list, access.Roles("admin"), nil, true},
		"with an object":  {list, access.Roles("admin").On("note"), nil, false},
		"ends the login":  {bye, access.Roles("admin"), func(_ *loginApp, s *Spec) { s.Sessions[0].Logout = bye }, false},
		"ends the others": {bye, access.Roles("admin"), func(_ *loginApp, s *Spec) { s.Sessions[0].EndOthers = bye }, false},
		"the fallback": {"GET " + route.Fallback, access.Roles("admin"), func(_ *loginApp, s *Spec) {
			s.Routes[slices.Index(s.Routes, "GET /")] = "GET " + route.Fallback
		}, true},
	} {
		a := newLoginApp(t, false)
		opened := 0
		pattern := tt.route
		if name == "the fallback" {
			pattern = "GET /"
		}
		a.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			who, ok := a.signedIn(a.secretOf(r))
			if slices.Contains(a.calls, "TakeRole") && strings.HasPrefix(who.Sub, "ghx") {
				opened++
			}
			if !ok || who.Role != "admin" {
				http.Error(w, "no", http.StatusForbidden)
				return
			}
			_, _ = io.WriteString(w, "a list")
		})
		s := a.spec()
		s.Sessions[0].Logout, s.Sessions[0].EndOthers, s.Sessions[0].Disable = "", "", nil
		s.Rules[tt.route] = tt.rule
		if tt.change != nil {
			tt.change(a, &s)
		}
		if r := check(s); a.count("TakeRole") != 1 || (opened > 0) != tt.opened || tt.opened && !r.green() {
			t.Errorf("%s: opened %d times after TakeRole:\n%s", name, opened, r)
		}
		if tt.opened {
			a.oldRole = true
			if r := check(s); r.count(broken) != 2 || !strings.Contains(r.String(), "BROKEN  "+afterTakeRole+"  "+tt.route) {
				t.Errorf("%s: want the page BROKEN:\n%s", name, r)
			}
		}
	}
}

// LoginCheck may show the text in Sees on the page that turns somebody away.
func TestSessionsRefusalWithSees(t *testing.T) {
	for _, status := range []int{200, 403} {
		a := newLoginApp(t, false)
		s := a.spec()
		do := s.Target.do
		s.Target.do = func(r *http.Request) exchange {
			if who := a.sessions[a.secretOf(r)].Sub; r.URL.Path == "/account" && a.users[who] != nil && a.users[who].disabled {
				return exchange{status: status, header: http.Header{}, body: who + "@example.test is disabled"}
			}
			return do(r)
		}
		s.Refusals = func(actor string) []Refusal { return []Refusal{{Body: actor + "@example.test is disabled"}} }
		wantGreen(t, s)
	}
}

// An application that ends every login of the user, and refuses new ones of the same second.
func TestSessionsControlNeedsTime(t *testing.T) {
	a := newLoginApp(t, true)
	s := a.spec()
	ended := map[string]int64{}
	do := s.Target.do
	s.Target.do = func(r *http.Request) exchange {
		c, ok := readJWT(a.secretOf(r))
		if ok && c.Iat <= ended[c.Sub] {
			return exchange{status: 401, header: http.Header{}}
		}
		out := do(r)
		if ok && r.URL.Path == "/logout" {
			ended[c.Sub] = a.time.at.Unix()
		}
		return out
	}
	wantGreen(t, s)
}

// The report lists what nobody asked for, by the kind of login.
func TestSessionsNotWatched(t *testing.T) {
	const title = "\nNot checked what happens to a login afterwards. Set it in Sessions:\n"
	a := newLoginApp(t, false)
	s := a.spec()
	token := s.Actors[0]
	token.Name, token.User, token.Role = "api", "anna", "read token"
	token.Login = func() (Auth, error) {
		secret := a.start("anna")
		return func(r *http.Request) error { r.Header.Set("Authorization", "Bearer "+secret); return nil }, nil
	}
	s.Actors = append(s.Actors, token)
	s.Target = Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if secret, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
			r.AddCookie(&http.Cookie{Name: "session", Value: secret})
		}
		a.ServeHTTP(w, r)
	}))
	full := s.Sessions[0]
	for name, tt := range map[string]struct {
		sessions []Session
		want     string
	}{
		"nothing":       {nil, "  anna (cookie session): no entry\n  api (Authorization): no entry\n"},
		"empty":         {[]Session{{}}, "  anna (cookie session): logout, login whose time is over, disabled account, role taken away, session ID from before the login\n  api (Authorization): no entry\n"},
		"logout":        {[]Session{{Logout: logout}}, "  anna (cookie session): login whose time is over, disabled account, role taken away, session ID from before the login\n  api (Authorization): no entry\n"},
		"all of root":   {[]Session{full}, "  anna (cookie session): login whose time is over, session ID from before the login\n  api (Authorization): no entry\n"},
		"two of a kind": {[]Session{{Logout: logout}, {Actor: "root", TakeRole: full.TakeRole, NewUser: full.NewUser}}, "  anna (cookie session): login whose time is over, disabled account, session ID from before the login\n  api (Authorization): no entry\n"},
		"token as well": {[]Session{full, {Actor: "api", Logout: logout}}, "  anna (cookie session): login whose time is over, session ID from before the login\n  api (Authorization): login whose time is over, disabled account\n"},
	} {
		s.Sessions = tt.sessions
		r := check(s)
		if !r.green() || !strings.Contains(r.String()+"\n", title+tt.want+"\n") {
			t.Errorf("%s: want green, and\n%s\ngot\n%s", name, tt.want, r)
		}
	}
	// Everything is there.
	s.Actors = s.Actors[:3]
	full.SignIn = logout // any route, because it has no login form
	full.Expire = func(string) error { clear(a.sessions); return nil }
	s.Sessions = []Session{full}
	if r := check(s); strings.Contains(r.String(), title) {
		t.Errorf("want nothing listed:\n%s", r)
	}
}

// ProveRoutes asks for the routes that Sessions names, also if they are left out, and notices each
// loss there.
var sessionProofs = map[string]string{"end": logout, "active": account, "role": usersNow, "others": password}

func provingSessions(token bool, proofs ...Proof) func(t *testing.T) {
	return func(t *testing.T) {
		ProveRoutes(t, func(t *testing.T, off string) Spec {
			a := newLoginApp(t, token)
			a.trace = &Trace{}
			switch off {
			case "end":
				a.keepsLogin = true
			case "active":
				a.ignoresDisabled = true
			case "role":
				a.oldRole = true
			case "others":
				a.keepsOthers = true
			case "list":
				a.ignoresEnded = true
			}
			s := a.spec()
			if off == "end all" { // Disable itself should have ended the logins
				s.Sessions[0].Disable = func(string) error { a.trace.Ran("end all"); return nil }
			}
			return s
		}, proofs...)
	}
}

func init() {
	add := func(name string, green bool, want, not []string, run func(*testing.T)) {
		c := proofCases["no proofs"] // for its type
		c.run, c.green, c.want, c.not = run, green, want, not
		proofCases[name] = c
	}
	var all []Proof
	for _, name := range sortedKeys(sessionProofs) {
		all = append(all, Proof{Defence: name, Routes: []string{sessionProofs[name]}, Runs: []string{name}})
	}
	reason := func(routes ...string) Proof { return Proof{Unproven: "not what this case is about", Routes: routes} }
	rest := reason("GET /form", readNote, setName)
	for kind, token := range bothKinds {
		add("sessions, "+kind, true, []string{"\nGUARDED  end:", afterLogout + "  " + logout, "\nGUARDED  active:", afterDisable + "  " + account,
			"\nGUARDED  role:", afterTakeRole + "  " + usersNow, "\nGUARDED  others:", afterOthers + "  " + password},
			[]string{"UNGUARDED", "UNPROVEN"}, provingSessions(token, append(slices.Clone(all), rest)...))
	}
	// The code ran while LoginCheck was asked again, or in Disable. Both belong to the attack.
	add("sessions, list of ended tokens", true, []string{"\nGUARDED  list:", afterLogout + "  " + logout}, []string{"UNPROVEN"},
		provingSessions(true, Proof{Defence: "list", Routes: []string{logout}, Runs: []string{"list"}}, rest, reason(account, password, usersNow)))
	add("sessions, in Disable", true, []string{"\nGUARDED  end all:", afterDisable + "  " + account}, []string{"UNPROVEN"},
		provingSessions(false, Proof{Defence: "end all", Routes: []string{account}, Runs: []string{"end all"}}, rest, reason(logout, password, usersNow)))
	add("sessions without a proof", false, []string{"UNPROVEN  3 routes were attacked, but no Proof names them", `"` + account + `"`, `"` + password + `"`, `"` + usersNow + `"`},
		[]string{"UNGUARDED"}, provingSessions(false, Proof{Defence: "end", Routes: []string{logout}, Runs: []string{"end"}}, rest))
	add("sessions, nothing taken out", false, []string{"UNGUARDED  nothing:", logout, password}, []string{"\nGUARDED", "UNPROVEN"},
		provingSessions(false, Proof{Defence: "nothing", Routes: []string{logout, password}}, rest, reason(account, usersNow)))
	add("sessions, code not named", false, []string{"UNPROVEN  active: an attack succeeds without it, and reached code that the Proof does not name", `Runs: []string{"active"}`},
		[]string{"\nGUARDED"}, provingSessions(true, Proof{Defence: "active", Routes: []string{account}}, rest, reason(logout, password, usersNow)))
}

// An Exception and the baseline name the same finding in each run, although the user is a new one.
func TestSessionsAcceptedAndStored(t *testing.T) {
	inFolder(t)
	for kind, token := range bothKinds {
		for id, tt := range sessionFaults {
			forget(t)
			build := func(faulty bool) (*loginApp, Spec) {
				a := newLoginApp(t, token)
				if faulty {
					tt.fault(a)
				}
				return a, a.spec()
			}
			_, s := build(true)
			s.Exceptions = []Exception{{Route: tt.route, ID: id, Actors: []string{"root"}, Reason: "soon", Until: "2999-01-01"}}
			if r := check(s); !r.green() || len(r.accepted) != 1 {
				t.Errorf("%s, %s: the exception does not fit:\n%s", kind, id, r)
			}
			// It is fixed, so the exception is no longer needed.
			_, fixed := build(false)
			fixed.Exceptions = s.Exceptions
			if r := check(fixed); len(r.findings) != 1 || !strings.Contains(r.String(), "an exception is not needed") {
				t.Errorf("%s, %s: got\n%s", kind, id, r)
			}

			base := "testdata/" + kind + id + ".json"
			_, s = build(true)
			s.Baseline = base
			runFiles(t, s, baselineKind)
			a, s := build(true)
			s.Baseline = base
			r := runFiles(t, s, "")
			if !r.green() || len(r.inBaseline) != 1 {
				t.Errorf("%s, %s: the baseline does not fit:\n%s", kind, id, r)
			}
			text := readText(t, base)
			for _, secret := range a.secrets {
				if strings.Contains(text, secret) {
					t.Errorf("the baseline has a login")
				}
			}

			snap := "testdata/snap" + kind + id + ".json"
			_, s = build(false)
			s.Snapshot = snap
			runFiles(t, s, snapshotKind)
			_, s = build(false)
			s.Snapshot = snap
			if r := runFiles(t, s, ""); !r.green() {
				t.Errorf("%s: the snapshot differs from run to run:\n%s", kind, r)
			}
			if text := readText(t, snap); strings.Contains(text, "ghx") && strings.Contains(text, "ghx-") || !strings.Contains(text, logout) {
				t.Errorf("%s: the snapshot is\n%s", kind, text)
			}
			_, s = build(false)
			s.Snapshot, s.Sessions = snap, nil
			if r := runFiles(t, s, ""); r.green() || !strings.Contains(r.String(), logout) {
				t.Errorf("%s: want red without the entry in Sessions:\n%s", kind, r)
			}
		}
	}
}

// Whoever sets nothing gets only new lines, also with a baseline of v0.2.0.
func TestSessionsUpgrade(t *testing.T) {
	inFolder(t)
	a := newLoginApp(t, false)
	s := a.spec()
	s.Sessions = nil
	s.Baseline = "testdata/old.json"
	old := slices.DeleteFunc(activeAttacks(), func(id string) bool { return attackByID(id).Since == thirdRelease })
	writeText(t, s.Baseline, baseline{baselineAbout, 1, "2026-12-25", "2027-12-25", old, []baselineEntry{{Finding: foreignObject, Route: readNote, Actors: []string{"anna", "ben", "root"}}}}.String())
	onDay(t, "2027-01-01 12:00:00")
	a.anyNote = true
	if r := runFiles(t, s, ""); !r.green() || !strings.Contains(r.String(), "anna (cookie session): no entry") {
		t.Errorf("want green, and a line:\n%s", r)
	}
	// With an entry, the baseline has to learn the attacks that it asks for, and only those.
	s.Sessions = []Session{{Logout: logout}}
	r := runFiles(t, s, "")
	if len(r.findings) != 1 || !strings.Contains(r.String(), "attacks that the baseline does not know") || !strings.Contains(r.String(), afterLogout) || strings.Contains(r.String(), afterDisable) || strings.Contains(r.String(), keptSession) {
		t.Errorf("got\n%s", r)
	}
	a.keepsLogin = true
	runFiles(t, s, baselineKind)
	if r := runFiles(t, s, ""); !r.green() || len(r.inBaseline) != 2 {
		t.Errorf("want both accepted:\n%s", r)
	}
}

// LoginCheck answers without an error and without the text in Sees. Only an answer that is known to
// turn people away shows that the login ended.
func TestSessionsWithoutSees(t *testing.T) {
	const unsure = "cannot tell whether a login still works"
	html := func(status int, body, to string) exchange {
		h := http.Header{"Content-Type": {"text/html"}}
		if to != "" {
			h.Set("Location", to)
		}
		return exchange{status: status, header: h, body: body}
	}
	loginPage := func() exchange {
		return html(200, `<h1>Please sign in</h1><input name="csrf" value="`+rand.Text()+`">`, "")
	}
	for name, tt := range map[string]struct {
		visitor func() exchange // nil: 401
		ended   func() exchange
		refusal Refusal
		green   bool
	}{
		"another name":                {nil, func() exchange { return html(200, "deleted-17@example.test, your notes: 3", "") }, Refusal{}, false},
		"another name, login page":    {loginPage, func() exchange { return html(200, "deleted-17@example.test, your notes: 3", "") }, Refusal{}, false},
		"no content":                  {nil, func() exchange { return html(204, "", "") }, Refusal{}, false},
		"login page":                  {loginPage, loginPage, Refusal{}, true},
		"login page, but no visitor":  {nil, loginPage, Refusal{}, false},
		"disabled":                    {nil, func() exchange { return html(200, "Your account is disabled", "") }, Refusal{}, false},
		"disabled, in Refusals":       {nil, func() exchange { return html(200, "Your account is disabled", "") }, Refusal{Body: "Your account is disabled"}, true},
		"to the login page":           {func() exchange { return html(302, "", "/login") }, func() exchange { return html(302, "", "/login") }, Refusal{}, true},
		"to the login page, reason":   {func() exchange { return html(302, "", "/login") }, func() exchange { return html(302, "", "/login?reason=ended") }, Refusal{}, true},
		"to another page":             {func() exchange { return html(302, "", "/login") }, func() exchange { return html(302, "", "/welcome") }, Refusal{}, false},
		"to a login page, no visitor": {nil, func() exchange { return html(302, "", "/login") }, Refusal{}, false},
		"not found":                   {nil, func() exchange { return html(404, "", "") }, Refusal{}, true},
	} {
		for kind, token := range bothKinds {
			for only, id := range map[string]string{"Logout": afterLogout, "EndOthers": afterOthers, "Disable": afterDisable} {
				a := newLoginApp(t, token)
				s := a.spec()
				one := &s.Sessions[0]
				one.TakeRole = nil
				call := only
				switch only {
				case "Logout":
					one.EndOthers, one.Disable, one.NewUser, call = "", nil, nil, logout
				case "EndOthers":
					one.Logout, one.Disable, call = "", nil, password
				case "Disable":
					one.Logout, one.EndOthers = "", ""
				}
				alive := map[string]bool{}
				do := s.Target.do
				s.Target.do = func(r *http.Request) exchange {
					secret := a.secretOf(r)
					if _, ok := a.signedIn(secret); r.URL.Path != "/account" {
						return do(r)
					} else if ok {
						alive[secret] = true
						return do(r)
					}
					switch {
					case alive[secret] && slices.Contains(a.calls, call):
						return tt.ended()
					case tt.visitor != nil:
						return tt.visitor()
					}
					return do(r)
				}
				if tt.refusal != (Refusal{}) {
					s.Refusals = func(string) []Refusal { return []Refusal{tt.refusal} }
				}
				r := check(s)
				if tt.green {
					if !r.green() {
						t.Errorf("%s, %s, %s: want green, got\n%s", name, kind, only, r)
					}
				} else if len(r.findings) != 1 || r.count(inconclusive) != 1 || !strings.Contains(r.String(), unsure) || !strings.Contains(r.String(), "name it in Spec.Refusals") {
					t.Errorf("%s, %s, %s: want one INCONCLUSIVE for %s, got\n%s", name, kind, only, id, r)
				}
			}
		}
	}
}

// The account gets another name, and the login works on. That must not be green.
func TestSessionsAnotherName(t *testing.T) {
	for kind, token := range bothKinds {
		for _, field := range []string{"Disable", "EndOthers"} {
			a := newLoginApp(t, token)
			s := a.spec()
			named := map[string]string{}
			do := s.Target.do
			s.Target.do = func(r *http.Request) exchange {
				who, ok := a.signedIn(a.secretOf(r))
				if ok && r.URL.Path == "/password" && field == "EndOthers" {
					a.calls = append(a.calls, password)
					named[who.Sub] = "new-address@example.test"
					return exchange{status: 200, header: http.Header{}}
				}
				if ok && r.URL.Path == "/account" && named[who.Sub] != "" {
					return exchange{status: 200, header: http.Header{}, body: named[who.Sub]}
				}
				return do(r)
			}
			if field == "Disable" {
				s.Sessions[0].Disable = func(user string) error { named[user] = "deleted-17@example.test, your notes: 3"; return nil }
			}
			wantOnly(t, s, inconclusive, "use a text in Sees that stays")
			// With such a text, the hole shows.
			create := s.Sessions[0].NewUser
			s.Sessions[0].NewUser = func(name string) (Actor, error) {
				u, err := create(name)
				u.Sees = "number of " + name
				return u, err
			}
			inner := s.Target.do
			s.Target.do = func(r *http.Request) exchange {
				out := inner(r)
				if who, ok := a.signedIn(a.secretOf(r)); ok && r.URL.Path == "/account" {
					out.body += " number of " + who.Sub
				}
				return out
			}
			id := map[string]string{"Disable": afterDisable, "EndOthers": afterOthers}[field]
			if r := check(s); len(r.findings) != 1 || r.findings[0].id != id {
				t.Errorf("%s, %s: want %s, got\n%s", kind, field, id, r)
			}
		}
	}
}

// What the report says about a page and a redirect that may be harmless.
func TestSessionsAdvice(t *testing.T) {
	a := newLoginApp(t, false)
	s := a.spec()
	do := s.Target.do
	s.Target.do = func(r *http.Request) exchange {
		if who := a.sessions[a.secretOf(r)].Sub; r.URL.Path == "/account" && a.users[who] != nil && a.users[who].disabled {
			return exchange{status: 200, header: http.Header{}, body: "The account " + who + "@example.test is disabled"}
		}
		return do(r)
	}
	wantOnly(t, s, broken, "if that page says that the account is disabled, it is a refusal: name it in Spec.Refusals")
	s.Refusals = func(actor string) []Refusal {
		return []Refusal{{Body: "The account " + actor + "@example.test is disabled"}}
	}
	wantGreen(t, s)

	const maybe = "but the answer was a redirect, so perhaps nothing happened, for example because a CSRF token is missing: set Request.Token, or Request.Shows"
	for _, path := range []string{"/logout", "/password"} {
		for _, status := range []int{303, 200} {
			for _, shows := range []string{"", "ok"} {
				a := newLoginApp(t, false)
				s := a.spec()
				do := s.Target.do
				s.Target.do = func(r *http.Request) exchange {
					if r.URL.Path == path {
						return exchange{status: status, header: http.Header{"Location": {"/account?ok"}}}
					}
					return do(r)
				}
				s.Requests["POST "+path] = Request{Shows: shows}
				r := check(s)
				if len(r.findings) != 1 || r.count(broken) != 1 || strings.Contains(r.String(), maybe) != (status == 303 && shows == "") {
					t.Errorf("%s, %d, Shows %q: got\n%s", path, status, shows, r)
				}
			}
		}
	}
}

// Routes and LeftOut may have a route without a method.
func TestSessionsRouteWithoutMethod(t *testing.T) {
	const remark = " (but the attacks on logins used it, as Sessions or AccountIn says)\n"
	for name, tt := range map[string]struct {
		routes, leftOut []string
		want, not       []string
	}{
		"as it is":   {[]string{logout}, []string{logout}, []string{logout + remark}, nil},
		"no method":  {[]string{"/logout"}, []string{"/logout"}, []string{"    /logout" + remark}, nil},
		"both kinds": {[]string{"/logout", logout}, []string{"/logout", logout}, []string{"    /logout\n", logout + remark}, []string{"    /logout" + remark}},
	} {
		a := newLoginApp(t, false)
		s := a.spec()
		s.Routes = append(slices.DeleteFunc(s.Routes, func(r string) bool { return r == logout }), tt.routes...)
		s.LeftOut = []LeftOut{{Routes: append([]string{password}, tt.leftOut...), Reason: "x"}}
		r := check(s)
		if !r.green() || a.count(logout) != 1 {
			t.Errorf("%s: want green, and one logout:\n%s", name, r)
		}
		for _, want := range append(tt.want, password+remark) {
			if !strings.Contains(r.String(), want) {
				t.Errorf("%s: %q is missing:\n%s", name, want, r)
			}
		}
		for _, not := range tt.not {
			if strings.Contains(r.String(), not) {
				t.Errorf("%s: %q is there:\n%s", name, not, r)
			}
		}
	}
}

// Pages that send people without the role to the login page, with a reason in the address.
func TestSessionsRoleToLoginPage(t *testing.T) {
	a := newLoginApp(t, false)
	s := a.spec()
	s.Requests[usersNow] = Request{} // without Shows
	do := s.Target.do
	s.Target.do = func(r *http.Request) exchange {
		out := do(r)
		if to := map[int]string{401: "/login", 403: "/login?reason=role"}[out.status]; to != "" && r.Method == http.MethodGet {
			return exchange{status: 302, header: http.Header{"Location": {to}}}
		}
		return out
	}
	s.Refusals = func(string) []Refusal { return []Refusal{{Status: 302, Location: "/login?reason=role"}} } // for the ordinary attack
	wantGreen(t, s)
	s.Refusals = nil
	if r := check(s); strings.Contains(r.String(), cannotTellRole) || r.count(broken) > 0 {
		t.Errorf("got\n%s", r)
	}
	// A new user who is sent there has no access before TakeRole either.
	create := s.Sessions[0].NewUser
	s.Sessions[0].NewUser = func(name string) (Actor, error) { u, err := create(name); a.users[name].role = "user"; return u, err }
	if r := check(s); !strings.Contains(r.String(), "a page for the role did not open before TakeRole") {
		t.Errorf("got\n%s", r)
	}
}

// After EndOthers, one of three must get in: the sender, the new user again, or the actor.
func TestSessionsOthersControl(t *testing.T) {
	for name, tt := range map[string]struct {
		sender, again, actor bool
	}{
		"sender": {true, false, false}, "new user again": {false, true, false}, "actor": {false, false, true}, "nobody": {false, false, false},
	} {
		a := newLoginApp(t, false)
		s := a.spec()
		s.Sessions[0].Logout, s.Sessions[0].Disable, s.Sessions[0].TakeRole = "", nil, nil
		sender, before := "", map[string]bool{}
		do := s.Target.do
		s.Target.do = func(r *http.Request) exchange {
			secret := a.secretOf(r)
			who := a.sessions[secret].Sub
			out := do(r)
			if r.URL.Path == "/password" {
				for k := range a.sessions {
					before[k] = true
				}
				sender = secret
				return out
			}
			isNew := strings.HasPrefix(who, "ghx")
			ok := sender == "" || secret == sender && tt.sender || isNew && !before[secret] && tt.again || who == "root" && tt.actor
			if !ok {
				return exchange{status: 401, header: http.Header{}}
			}
			return out
		}
		r := check(s)
		if name == "nobody" {
			if len(r.findings) != 1 || !strings.Contains(r.String(), "nobody gets in after the request in EndOthers") {
				t.Errorf("%s: got\n%s", name, r)
			}
		} else if !r.green() {
			t.Errorf("%s: want green, got\n%s", name, r)
		}
	}
}

// What TakeRole ran belongs to each page for the role. What the application ran for a visitor, who is asked
// for comparison, belongs to none.
func TestSessionsTrace(t *testing.T) {
	const second = "GET /admin/log"
	a := newLoginApp(t, false)
	a.trace = &Trace{}
	a.HandleFunc(second, func(w http.ResponseWriter, r *http.Request) {
		if who, ok := a.signedIn(a.secretOf(r)); !ok || who.Role != "admin" {
			http.Error(w, "no", http.StatusForbidden)
			return
		}
		_, _ = io.WriteString(w, "log")
	})
	s := a.spec()
	s.Rules[second], s.Requests[second] = access.Roles("admin"), Request{Shows: "log"}
	s.Sessions[0].TakeRole = func(string) error { a.trace.Ran("take"); return nil }
	s.Sessions[0].Disable = func(string) error { return nil }
	do := s.Target.do
	s.Target.do = func(r *http.Request) exchange {
		if a.secretOf(r) == "" {
			a.trace.Ran("visitor")
		}
		return do(r)
	}
	r := check(s)
	if r.count(broken) != 3 {
		t.Errorf("want three findings:\n%s", r)
	}
	for _, route := range []string{usersNow, second} {
		if !r.ran[onSession][route]["take"] {
			t.Errorf("%s: TakeRole does not count: %v", route, r.ran[onSession])
		}
	}
	for route, names := range r.ran[onSession] {
		if names["visitor"] {
			t.Errorf("%s: the request of a visitor counts", route)
		}
	}
}

// A key in the address is sent again too.
func TestSessionsKeyInAddress(t *testing.T) {
	for _, faulty := range []bool{false, true} {
		a := newLoginApp(t, false)
		a.keepsLogin = faulty
		s := a.spec()
		do := s.Target.do
		s.Target.do = func(r *http.Request) exchange {
			q := r.URL.Query()
			if key := q.Get("key"); key != "" {
				r.AddCookie(&http.Cookie{Name: "session", Value: key})
			}
			return do(r)
		}
		inQuery := func(u *Actor) {
			name := cmp.Or(u.User, u.Name)
			u.Login = func() (Auth, error) {
				secret := a.start(name)
				return func(r *http.Request) error {
					q := r.URL.Query()
					q.Set("key", secret)
					r.URL.RawQuery = q.Encode()
					return nil
				}, nil
			}
		}
		for i := range s.Actors {
			inQuery(&s.Actors[i])
		}
		create := s.Sessions[0].NewUser
		s.Sessions[0].NewUser = func(name string) (Actor, error) { u, err := create(name); inQuery(&u); return u, err }
		r := check(s)
		if faulty != (len(r.findings) == 1 && r.findings[0].id == afterLogout) || !faulty && !r.green() {
			t.Errorf("faulty %t: got\n%s", faulty, r)
		}
		a.noSecrets(t, r)
	}
}

// TakeRole says nothing about these routes, and the report has to say so.
func TestSessionsRoleUntried(t *testing.T) {
	const two, write, own, all = "GET /admin/export", "POST /admin/clean", "GET /admin/notes/{id}", "GET /help"
	a := newLoginApp(t, false)
	for _, p := range []string{two, write, own, all} {
		a.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			who, ok := a.signedIn(a.secretOf(r))
			switch {
			case !ok:
				w.WriteHeader(http.StatusUnauthorized)
			case who.Role != "admin" && p != all && (p != two || who.Role != "support"):
				w.WriteHeader(http.StatusForbidden)
			default:
				_, _ = io.WriteString(w, "done "+a.notes[r.PathValue("id")][1])
			}
		})
	}
	s := a.spec()
	s.Actors = append(s.Actors, a.actor("sue", "support"))
	s.Rules[two], s.Rules[write] = access.Roles("admin", "support"), access.Roles("admin")
	s.Rules[own] = access.Roles("admin").On("note").RevealsExistence()
	s.Rules[all] = access.AnyOf(access.SignedIn, access.Roles("admin"))
	for _, p := range []string{two, write, all} {
		s.Requests[p] = Request{Shows: "done"}
	}
	want := []string{two + " as admin", own + " as admin", write + " as admin"}
	r := check(s)
	if got := slices.Sorted(slices.Values(r.roleUntried)); r.count(broken) > 0 || !slices.Equal(got, slices.Sorted(slices.Values(want))) ||
		!strings.Contains(r.String(), "\nNot tried whether these still open after the role was taken away.") {
		t.Errorf("want %q:\n%s", want, r)
	}
	s.Sessions[0].TakeRole = nil
	if r := check(s); len(r.roleUntried) > 0 {
		t.Errorf("without TakeRole, another line says it:\n%s", r)
	}
}
