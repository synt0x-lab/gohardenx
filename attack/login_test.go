package attack

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"html"
	"io"
	mathrand "math/rand/v2"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/gohardenx/access"
)

const (
	loginForm = "GET /login"
	signingIn = "POST /login"
	resetting = "POST /reset"
	rightWord = "Correct-Horse-7"
)

type formTry struct{ name, password string }

// formApp is a loginApp with a login form. Without a fault, each login gets a new session, and the answer to a
// wrong password is always the same.
type formApp struct {
	*loginApp
	account  string          // of root
	visitors map[string]bool // sessions of people who are not signed in
	gives    bool            // the form gives such a session
	csrf     string          // "session" or "cookie": what the token of the form belongs to
	json     bool            // the body of the login
	password string

	keeps  func(old string) bool // a fault: the login goes on with this session
	quiet  bool                  // and sets no cookie then
	stays  bool                  // whoever is signed in already gets no other login
	second bool                  // a login has a second step

	fails  func(w http.ResponseWriter, r *http.Request, name string, n int) // the answer to a wrong password, the n-th for this name
	reset  func(w http.ResponseWriter, r *http.Request, name string)
	flash  map[string]string // messages for the next page
	tries  map[string]int
	posted []formTry
}

func newFormApp(t *testing.T, token bool) *formApp {
	a := &formApp{loginApp: newLoginApp(t, token), account: "root@example.test", visitors: map[string]bool{}, password: rightWord,
		keeps: func(string) bool { return false }, flash: map[string]string{}, tries: map[string]int{},
		fails: func(w http.ResponseWriter, _ *http.Request, _ string, _ int) {
			http.Error(w, "wrong name or password", http.StatusUnauthorized)
		},
		reset: func(w http.ResponseWriter, _ *http.Request, _ string) {
			_, _ = io.WriteString(w, "look into your mail")
		}}
	set := func(w http.ResponseWriter, name, value string) {
		http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	}
	a.HandleFunc(loginForm, func(w http.ResponseWriter, r *http.Request) {
		id := a.secretOf(r)
		if _, live := a.sessions[id]; !live && !a.visitors[id] && (a.gives || a.csrf == "session") {
			id = rand.Text()
			a.visitors[id] = true
			a.secrets = append(a.secrets, id)
			set(w, a.cookie, id)
		}
		token := mac(id)
		if a.csrf == "cookie" {
			token = rand.Text()
			set(w, "csrf", token)
		}
		if c, err := r.Cookie("flash"); err == nil {
			_, _ = fmt.Fprintf(w, "<p>%s</p>", a.flash[c.Value])
		}
		_, _ = io.WriteString(w, a.flash[r.URL.Query().Get("message")])
		_, _ = fmt.Fprintf(w, `<input name="csrf" value="%s">`, token)
	})
	a.HandleFunc(signingIn, func(w http.ResponseWriter, r *http.Request) {
		old := a.secretOf(r)
		token := mac(old)
		if c, err := r.Cookie("csrf"); err == nil && a.csrf == "cookie" {
			token = c.Value
		}
		body := formTry{r.PostFormValue("name"), r.PostFormValue("password")}
		if a.json {
			var in map[string]string
			_ = json.NewDecoder(r.Body).Decode(&in)
			body = formTry{in["name"], in["password"]}
		}
		if a.csrf != "" && r.PostFormValue("csrf") != token {
			http.Error(w, "no token", http.StatusForbidden)
			return
		}
		a.posted = append(a.posted, body)
		if body.name != a.account || body.password != a.password {
			a.tries[body.name]++
			a.fails(w, r, body.name, a.tries[body.name])
			return
		}
		if _, live := a.signedIn(old); live && a.stays {
			http.Redirect(w, r, "/account", http.StatusSeeOther)
			return
		}
		if a.second {
			set(w, "step", rand.Text())
			http.Redirect(w, r, "/login/code", http.StatusSeeOther)
			return
		}
		if a.token {
			_ = json.NewEncoder(w).Encode(map[string]string{"token": a.start("root")})
			return
		}
		if old != "" && a.keeps(old) {
			a.trace.Ran("new")
			a.sessions[old] = loginClaims{"root", "admin", a.time.at.Unix()}
			if !a.quiet {
				set(w, a.cookie, old)
			}
		} else {
			set(w, a.cookie, a.start("root"))
		}
		http.Redirect(w, r, "/account", http.StatusSeeOther)
	})
	a.HandleFunc(resetting, func(w http.ResponseWriter, r *http.Request) {
		name := r.PostFormValue("name")
		a.posted = append(a.posted, formTry{name: name})
		a.reset(w, r, name)
	})
	return a
}

// known reports whether a session is of a visitor, or of somebody who is signed in.
func (a *formApp) known(id string) (visitor, live bool) {
	_, live = a.sessions[id]
	return a.visitors[id], live
}

func (a *formApp) spec() Spec {
	s := a.loginApp.spec()
	s.Routes = a.Routes()
	s.Rules[loginForm], s.Rules[signingIn], s.Rules[resetting] = access.Public, access.Public, access.Public
	login := Request{Body: Form(url.Values{"name": {a.account}, "password": {rightWord}, "remember": {"1"}}), AccountIn: "name", PasswordIn: "password"}
	if a.json {
		login.Body = JSON(map[string]string{"name": a.account, "password": rightWord})
	}
	if a.csrf != "" {
		login.Token = Token{From: loginForm, Field: "csrf"}
	}
	s.Requests[signingIn] = login
	s.Requests[resetting] = Request{Body: Form(url.Values{"name": {a.account}}), AccountIn: "name"}
	s.Sessions = []Session{{Actor: "root", SignIn: signingIn}}
	return s
}

// leaveOut keeps the ordinary attacks away from a route.
func leaveOut(s *Spec, route string) {
	delete(s.Rules, route)
	s.LeftOut = append(s.LeftOut, LeftOut{Routes: []string{route}, Reason: "sends mails"})
}

// noTyped fails if the report shows a login, a password or an account.
func (a *formApp) noTyped(t *testing.T, r *report) {
	t.Helper()
	a.noSecrets(t, r)
	for _, p := range a.posted {
		for _, s := range []string{p.name, p.password} {
			if s != "" && strings.Contains(r.String(), s) {
				t.Errorf("the report shows what was typed:\n%s", r)
				return
			}
		}
	}
}

// loginFaults are one fault for each attack.
var loginFaults = map[string]func(*formApp){
	keptSession: func(a *formApp) { a.keeps = func(string) bool { return true } },
	knownAccount: func(a *formApp) {
		a.fails = a.says("wrong password", "no such account")
	},
}

// says answers in one way for the account of root, and in another one for all others.
func (a *formApp) says(known, unknown string) func(http.ResponseWriter, *http.Request, string, int) {
	return func(w http.ResponseWriter, _ *http.Request, name string, _ int) {
		a.trace.Ran("answer")
		text := unknown
		if name == a.account {
			text = known
		}
		http.Error(w, text, http.StatusUnauthorized)
	}
}

func nothingBut(r *report, v verdict, id, route string) bool {
	return len(r.findings) == 1 && r.findings[0].verdict == v && r.findings[0].id == id && r.findings[0].route == route
}

func TestLogin(t *testing.T) {
	for name, change := range map[string]func(*formApp){
		"plain":                 func(*formApp) {},
		"JSON":                  func(a *formApp) { a.json = true },
		"a session before":      func(a *formApp) { a.gives = true },
		"token of the session":  func(a *formApp) { a.csrf = "session" },
		"token in a cookie":     func(a *formApp) { a.csrf = "cookie" },
		"both cookies":          func(a *formApp) { a.csrf, a.gives = "cookie", true },
		"a cookie of this host": func(a *formApp) { a.cookie, a.csrf = "__Host-session", "session" },
	} {
		a := newFormApp(t, false)
		change(a)
		r := check(a.spec())
		var none []string // only some of them give a session before the login
		if !a.gives && a.csrf != "session" {
			none = []string{signingIn}
		}
		if held := r.heldOn[signingIn]; held != heldWithoutSignIn(t, false, change)+1 {
			t.Errorf("%s: the attack is not among what held: %d", name, held)
		}
		if !r.green() || !slices.Equal(r.noVisitor, none) || len(r.otherSession)+len(r.noCookie)+len(r.noAccountIn) > 0 || !slices.Equal(r.accountAlike, []string{resetting, signingIn}) || !slices.Equal(r.accountUnsure, []string{resetting}) {
			t.Errorf("%s: want green, and only the usual lists:\n%s", name, r)
		}
		a.noTyped(t, r)

		// The attack finds it with each kind of application too.
		for id, fault := range loginFaults {
			a := newFormApp(t, false)
			change(a)
			fault(a)
			r := check(a.spec())
			who := map[string]string{keptSession: "root", knownAccount: Anonymous}[id]
			if !nothingBut(r, broken, id, signingIn) || !slices.Equal(r.findings[0].actors, []string{who}) {
				t.Errorf("%s: want only %s:\n%s", name, id, r)
			}
			if !strings.Contains(r.String(), "BROKEN  "+id+"  "+signingIn+": "+attackByID(id).Title+" ["+attackByID(id).CWE[0]+"]\n") {
				t.Errorf("%s: %s has another text:\n%s", name, id, r)
			}
			if id == keptSession && (!strings.Contains(r.String(), "the cookie "+a.cookie+" alone") || strings.Contains(r.String(), "csrf")) {
				t.Errorf("%s: the report does not name the one cookie:\n%s", name, r)
			}
			a.noTyped(t, r)
		}
	}
}

// Each kind of value from before the login finds a fault that no other finds, also if the login that goes on with
// the old session sets no cookie.
func TestLoginKeepsOne(t *testing.T) {
	for name, tt := range map[string]struct {
		keeps func(a *formApp, id string) bool
		want  string
	}{
		"given before": {func(a *formApp, id string) bool { visitor, _ := a.known(id); return visitor }, "with a value that the application gave before the login;"},
		"invented": {func(a *formApp, id string) bool {
			visitor, live := a.known(id)
			_, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(id) // the form of a real one
			return !visitor && !live && len(id) == 26 && err == nil
		}, "with a value that was invented;"},
		"of another user": {func(a *formApp, id string) bool { _, live := a.known(id); return live && a.sessions[id].Sub != "root" }, "with a value of a session of anna;"},
	} {
		for _, quiet := range []bool{false, true} {
			for _, csrf := range []string{"", "cookie"} {
				a := newFormApp(t, false)
				a.gives, a.quiet, a.csrf = true, quiet, csrf
				if name == "invented" {
					a.gives = false // the form would give a session of its own instead
				}
				a.keeps = func(id string) bool { return tt.keeps(a, id) }
				r := check(a.spec())
				if !nothingBut(r, broken, keptSession, signingIn) || !strings.Contains(r.String(), tt.want) {
					t.Errorf("%s, quiet %v, %q: want it found %q:\n%s", name, quiet, csrf, tt.want, r)
				}
				a.noTyped(t, r)
			}
		}
	}
}

// The page with the CSRF token is another one, and only that one gives a session.
func TestLoginSessionFromTokenPage(t *testing.T) {
	const page = "GET /start"
	a := newFormApp(t, false)
	a.csrf, a.quiet = "session", true
	a.keeps = func(id string) bool { visitor, _ := a.known(id); return visitor }
	a.HandleFunc(page, func(w http.ResponseWriter, _ *http.Request) {
		id := rand.Text()
		a.visitors[id] = true
		http.SetCookie(w, &http.Cookie{Name: "session", Value: id})
		_, _ = fmt.Fprintf(w, `<input name="csrf" value="%s">`, mac(id))
	})
	s := a.spec()
	s.Rules[page] = access.Public
	q := s.Requests[signingIn]
	q.Token.From = page
	s.Requests[signingIn] = q
	do := s.Target.do
	s.Target.do = func(r *http.Request) exchange {
		if r.Method+" "+r.URL.Path == loginForm {
			return exchange{status: 200, header: http.Header{}}
		}
		return do(r)
	}
	if r := check(s); !nothingBut(r, broken, keptSession, signingIn) || !strings.Contains(r.String(), "that the application gave before the login") {
		t.Errorf("want it found:\n%s", r)
	}
}

// Another page gives the session, and the application keeps only what it gave itself. That page is opened if
// LeftOut does not have it. Otherwise the report says what was not tried.
func TestLoginSessionFromHomePage(t *testing.T) {
	const line = "because no page gave a visitor one. If one does, it must be in Routes and not in\nLeftOut, and Request.Params must fill its placeholders:\n  POST /login\n"
	for name, tt := range map[string]struct {
		route  string
		change func(*Spec, string)
		found  bool
	}{
		"home page": {"GET /{$}", func(s *Spec, p string) { s.Rules[p] = access.Public }, true},
		"for everyone": {"GET /shop/", func(s *Spec, p string) {
			s.Rules[p], s.Requests[p] = access.Public, Request{Params: Params{Tail: "x"}}
		}, true},
		"any method": {"/start", func(s *Spec, p string) { s.Rules["GET "+p] = access.Public }, true},
		"with a value": {"GET /shop/{name}", func(s *Spec, p string) {
			s.Rules[p], s.Requests[p] = access.Public, Request{Params: Params{"name": "x"}}
		}, true},
		"fallback":           {"GET / (fallback)", func(s *Spec, p string) { s.Rules[p] = access.Public }, true},
		"fallback, left out": {"GET / (fallback)", leaveOutNew, false},
		"left out":           {"GET /{$}", leaveOutNew, false},
		// The route of the notes needs an ID. Without one, its address would be this one.
		"left out, below a placeholder": {"GET /notes/{$}", leaveOutNew, false},
		"another host":                  {"GET shop.test/{$}", func(s *Spec, p string) { s.Rules[p] = access.Public }, false},
		"a form":                        {"POST /cart", func(s *Spec, p string) { s.Rules[p] = access.Public }, false},
	} {
		for _, csrf := range []string{"", "cookie"} {
			a := newFormApp(t, false)
			a.csrf = csrf
			a.keeps = func(id string) bool { visitor, _ := a.known(id); return visitor }
			opened := 0
			a.HandleFunc(strings.TrimSuffix(tt.route, " (fallback)"), func(w http.ResponseWriter, r *http.Request) {
				if name == "any method" && r.Method != http.MethodGet {
					http.Error(w, "no", http.StatusMethodNotAllowed)
					return
				}
				opened++
				id := rand.Text()
				a.visitors[id] = true
				a.secrets = append(a.secrets, id)
				http.SetCookie(w, &http.Cookie{Name: "session", Value: id, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
			})
			s := a.spec()
			if at := slices.Index(s.Routes, "GET /"); at >= 0 {
				s.Routes[at] = tt.route
			}
			tt.change(&s, tt.route)
			r := check(s)
			if tt.found {
				if !nothingBut(r, broken, keptSession, signingIn) || !strings.Contains(r.String(), "with a value that the application gave before the login;") || len(r.noVisitor) > 0 {
					t.Errorf("%s, %q: want it found:\n%s", name, csrf, r)
				}
				continue
			}
			if !r.green() || !strings.Contains(r.String(), line) {
				t.Errorf("%s, %q: want green, and a line:\n%s", name, csrf, r)
			}
			if opened > 0 && strings.Contains(name, "left out") || slices.Contains(a.calls, "GET /cart") {
				t.Errorf("%s was opened", tt.route)
			}
			a.noTyped(t, r)
		}
	}
}

// The attack signs in three times, and once more only if it had to look for the session on other pages.
func TestLoginSent(t *testing.T) {
	for _, home := range []bool{false, true} {
		a := newFormApp(t, false)
		a.gives = !home
		a.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
			http.SetCookie(w, &http.Cookie{Name: "session", Value: rand.Text(), Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
		})
		s := a.spec()
		s.Rules["GET /{$}"] = access.Public
		leaveOut(&s, signingIn)
		s.Requests[signingIn] = Request{Body: s.Requests[signingIn].Body}
		r := check(s)
		if want := map[bool]int{false: 3, true: 4}[home]; !r.green() || countRight(a) != want {
			t.Errorf("home page %v: %d logins, want %d:\n%s", home, countRight(a), want, r)
		}
	}
}

func countRight(a *formApp) (n int) {
	for _, p := range a.posted {
		if p.password == rightWord {
			n++
		}
	}
	return n
}

func leaveOutNew(s *Spec, route string) {
	s.LeftOut = append(s.LeftOut, LeftOut{Routes: []string{route}, Reason: "x"})
}

// The page of LoginCheck gives the session, and only the attacks on logins open it.
func TestLoginSessionFromLoginCheck(t *testing.T) {
	a := newFormApp(t, false)
	a.keeps = func(id string) bool { visitor, _ := a.known(id); return visitor }
	s := a.spec()
	delete(s.Rules, account)
	leaveOutNew(&s, account)
	do := s.Target.do
	s.Target.do = func(r *http.Request) exchange {
		out := do(r)
		if r.URL.Path == "/account" && a.secretOf(r) == "" {
			id := rand.Text()
			a.visitors[id] = true
			out.header.Add("Set-Cookie", "session="+id+"; Path=/")
		}
		return out
	}
	if r := check(s); !nothingBut(r, broken, keptSession, signingIn) || !strings.Contains(r.String(), "that the application gave before the login") {
		t.Errorf("want it found:\n%s", r)
	}
}

// The fallback is no page: with it at the top of Routes, the form is found all the same.
func TestLoginFormBehindFallback(t *testing.T) {
	a := newFormApp(t, false)
	a.gives = true
	a.keeps = func(id string) bool { visitor, _ := a.known(id); return visitor }
	s := a.spec()
	leaveOut(&s, loginForm) // so that nothing but the visit to the form opens it
	fallback := "GET / (fallback)"
	s.Routes = append([]string{fallback}, s.Routes...)
	s.Rules[fallback] = access.Nobody
	if r := check(s); !nothingBut(r, broken, keptSession, signingIn) || !strings.Contains(r.String(), "that the application gave before the login") {
		t.Errorf("want it found:\n%s", r)
	}
}

// A form that takes only the cookie against CSRF that the application gave: with an invented one, the login
// would be refused, and that would say nothing about the session.
func TestLoginSignedToken(t *testing.T) {
	a := newFormApp(t, false)
	s := a.spec()
	given := map[string]bool{}
	give := func() string { id := rand.Text(); given[id] = true; return id }
	for i := range s.Actors {
		login := s.Actors[i].Login
		s.Actors[i].Login = func() (Auth, error) {
			auth, err := login()
			id := give()
			return func(r *http.Request) error { r.AddCookie(&http.Cookie{Name: "csrf", Value: id}); return auth(r) }, err
		}
	}
	do := s.Target.do
	s.Target.do = func(r *http.Request) exchange {
		c, err := r.Cookie("csrf")
		if r.Method+" "+r.URL.Path == signingIn && err == nil && !given[c.Value] {
			return exchange{status: 403, header: http.Header{}}
		}
		out := do(r)
		if r.Method+" "+r.URL.Path == loginForm && err != nil {
			out.header.Add("Set-Cookie", "csrf="+give()+"; Path=/")
		}
		return out
	}
	if r := check(s); !r.green() {
		t.Errorf("want green:\n%s", r)
	}
}

// Anna gets a login that no longer works just then. So Ben has to be the other user.
func TestLoginOtherSessionIsAlive(t *testing.T) {
	a := newFormApp(t, false)
	a.keeps = func(id string) bool { return a.sessions[id].Sub == "ben" }
	s := a.spec()
	login := s.Actors[0].Login
	s.Actors[0].Login = func() (Auth, error) {
		if len(a.posted) > 4 { // the ordinary attacks send four
			return a.with(rand.Text()), nil
		}
		return login()
	}
	if r := check(s); !nothingBut(r, broken, keptSession, signingIn) || !strings.Contains(r.String(), "of a session of ben") {
		t.Errorf("want it found with the session of ben:\n%s", r)
	}
}

// The login refuses a session that it does not know, and keeps the one of another user.
func TestLoginRefusesOneKeepsAnother(t *testing.T) {
	a := newFormApp(t, false)
	a.keeps = func(id string) bool { _, live := a.known(id); return live }
	s := a.spec()
	do := s.Target.do
	s.Target.do = func(r *http.Request) exchange {
		if visitor, live := a.known(a.secretOf(r)); a.secretOf(r) != "" && !visitor && !live && r.URL.Path == "/login" {
			return exchange{status: 400, header: http.Header{}}
		}
		return do(r)
	}
	if r := check(s); !nothingBut(r, broken, keptSession, signingIn) || !strings.Contains(r.String(), "of a session of anna") {
		t.Errorf("want the finding, and not what went wrong before:\n%s", r)
	}
}

// The form is not at the address of the login, and the session is on the page that LoginCheck leads to.
func TestLoginSessionFromAnotherPage(t *testing.T) {
	for _, at := range []string{"GET /start", "GET /{page}"} {
		a := newFormApp(t, false)
		a.quiet = true
		a.keeps = func(id string) bool { visitor, _ := a.known(id); return visitor }
		a.HandleFunc(at, func(w http.ResponseWriter, _ *http.Request) {
			id := rand.Text()
			a.visitors[id] = true
			http.SetCookie(w, &http.Cookie{Name: "session", Value: id})
		})
		s := a.spec()
		s.LeftOut = append(s.LeftOut, LeftOut{Routes: []string{at}, Reason: "x"})
		do := s.Target.do
		s.Target.do = func(r *http.Request) exchange {
			out := do(r)
			if r.URL.Path == "/account" && out.status == 401 {
				return exchange{status: 303, header: http.Header{"Location": {"/start"}}}
			}
			return out
		}
		if r := check(s); !nothingBut(r, broken, keptSession, signingIn) {
			t.Errorf("%s: want it found:\n%s", at, r)
		}
	}
}

// Only a login that surely worked can be held.
func TestLoginUndecided(t *testing.T) {
	status := func(path string, code int, from func(*formApp) bool) func(*formApp, *Spec) {
		return func(a *formApp, _ *Spec) {
			a.answer = func(r *http.Request) int {
				if r.Method+" "+r.URL.Path == path && from(a) {
					return code
				}
				return 0
			}
		}
	}
	always := func(*formApp) bool { return true }
	afterLogin := func(a *formApp) bool { return len(a.posted) > 4 } // the ordinary attacks send four
	for name, tt := range map[string]struct {
		change func(*formApp, *Spec)
		want   []string
	}{
		"wrong password": {func(a *formApp, _ *Spec) { a.password = "another" }, []string{noLogin, "needs the right name and password"}},
		"led back": {func(a *formApp, _ *Spec) {
			a.password = "another"
			a.fails = func(w http.ResponseWriter, r *http.Request, _ string, _ int) {
				http.Redirect(w, r, "/login", http.StatusSeeOther)
			}
		}, []string{noLogin, "may lead back to the form", "set Request.Token"}},
		"no token": {func(a *formApp, s *Spec) {
			a.csrf = "session"
			// The ordinary attacks see that too.
			leaveOut(s, signingIn)
		}, []string{noLogin, "perhaps a Token"}},
		"answered, but not in": {func(a *formApp, _ *Spec) {
			a.password = "another"
			a.fails = func(http.ResponseWriter, *http.Request, string, int) {}
		}, []string{noLogin, "does not show the text in Sees with its cookies"}},
		"second step":          {func(a *formApp, _ *Spec) { a.second = true }, []string{noLogin, "If the login has a second step, name an Actor who has only done the first one"}},
		"rate limit":           {status(signingIn, 429, always), []string{"the login ended in an error", "raise it in the test"}},
		"server error":         {status(signingIn, 500, always), []string{"the login ended in an error"}},
		"rate limit later":     {status(signingIn, 429, func(a *formApp) bool { return len(a.posted) > 5 }), []string{"the login ended in an error"}},
		"refused later":        {status(signingIn, 403, func(a *formApp) bool { return len(a.posted) > 5 }), []string{noLogin, "It worked without a cookie from before, and not with one that has a value that was invented"}},
		"LoginCheck is broken": {status(account, 500, afterLogin), []string{"LoginCheck ended in an error"}},
		"no Token of the form": {func(a *formApp, s *Spec) {
			q := s.Requests[signingIn]
			q.Token = Token{From: account, Field: "csrf"}
			s.Requests[signingIn] = q
			leaveOut(s, signingIn)
		}, []string{"no CSRF token for anonymous"}},
		"a page without Sees": {func(a *formApp, s *Spec) {
			do := s.Target.do
			s.Target.do = func(r *http.Request) exchange {
				out := do(r)
				if c := a.secretOf(r); r.URL.Path == "/account" && c != "" && out.status == 401 {
					return exchange{status: 200, body: "hello", header: http.Header{}}
				}
				return out
			}
		}, []string{"cannot tell whether a cookie from before the login signs in", "name it in Spec.Refusals"}},
		"lets everybody in": {func(a *formApp, s *Spec) {
			do := s.Target.do
			s.Target.do = func(r *http.Request) exchange {
				out := do(r)
				if c := a.secretOf(r); r.URL.Path == "/account" && c != "" && out.status == 401 {
					return exchange{status: 200, body: "root@example.test", header: http.Header{}}
				}
				return out
			}
		}, []string{"a cookie from before the login signs root in already"}},
	} {
		a := newFormApp(t, false)
		s := a.spec()
		q := s.Requests[signingIn]
		q.AccountIn, q.PasswordIn = "", "" // the other attack has tests of its own
		s.Requests[signingIn] = q
		tt.change(a, &s)
		r := check(s)
		at := slices.IndexFunc(r.findings, func(f *finding) bool {
			return f.verdict == inconclusive && slices.Equal(f.actors, []string{"root"}) && strings.Contains(f.title, tt.want[0])
		})
		if at < 0 || r.heldOn[keptSession] > 0 || r.count(broken) > 0 {
			t.Errorf("%s: want INCONCLUSIVE with %q:\n%s", name, tt.want, r)
			continue
		}
		for _, want := range tt.want[1:] {
			if !strings.Contains(r.findings[at].evidence, want) {
				t.Errorf("%s: %q is missing in %q", name, want, r.findings[at].evidence)
			}
		}
		a.noTyped(t, r)
	}
}

// A login that is not in a cookie has no session ID that could be planted. The report says that it was not
// tried, and the wrong password is still no silent green.
func TestLoginToken(t *testing.T) {
	a := newFormApp(t, true)
	r := check(a.spec())
	if !r.green() || !strings.Contains(r.String(), "no cookie\nsigns the user in after it:\n  POST /login as root\n") {
		t.Errorf("want green, and a line:\n%s", r)
	}
	if held := r.heldOn[signingIn]; held != heldWithoutSignIn(t, true, func(*formApp) {}) {
		t.Errorf("the attack counts as held, although it was not tried: %d", held)
	}
	a.noTyped(t, r)

	a = newFormApp(t, true)
	a.password = "another"
	s := a.spec()
	s.Requests[resetting] = Request{}
	if r := check(s); r.green() || len(r.noCookie) > 0 || !strings.Contains(r.String(), noLogin) {
		t.Errorf("want red, because nobody signed in:\n%s", r)
	}
}

// heldWithoutSignIn counts what is held on the login without SignIn.
func heldWithoutSignIn(t *testing.T, token bool, change func(*formApp)) int {
	a := newFormApp(t, token)
	change(a)
	s := a.spec()
	s.Sessions = nil
	return check(s).heldOn[signingIn]
}

// The application also takes a token, but the login gives a cookie, and keeps the one from before.
func TestLoginTokenAndCookie(t *testing.T) {
	a := newFormApp(t, false)
	a.gives, a.quiet = true, true
	a.keeps = func(string) bool { return true }
	s := a.spec()
	s.Actors[2].Login = func() (Auth, error) {
		id := a.start("root")
		return func(r *http.Request) error { r.Header.Set("X-Token", id); return nil }, nil
	}
	s.Target = Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if id := r.Header.Get("X-Token"); id != "" {
			r.AddCookie(&http.Cookie{Name: "session", Value: id})
		}
		a.ServeHTTP(w, r)
	}))
	if r := check(s); !nothingBut(r, broken, keptSession, signingIn) || len(r.noCookie) > 0 {
		t.Errorf("want it found:\n%s", r)
	}
}

// What cannot be tried with the session of another user is listed.
func TestLoginOtherSession(t *testing.T) {
	const nobody = "POST /login: no other user among Actors has such a cookie, and gets a new one with each Login"
	for name, tt := range map[string]struct {
		change func(*formApp, *Spec)
		want   string
	}{
		"nobody else": {func(_ *formApp, s *Spec) {
			root := s.Actors[2]
			s.Actors = []Actor{root}
			s.Rules, s.Objects = access.Rules{account: access.SignedIn, usersNow: access.Roles("admin"), loginForm: access.Public, signingIn: access.Public, resetting: access.Public}, nil
			delete(s.Requests, "GET /form")
			delete(s.Requests, setName)
			s.LeftOut = append(s.LeftOut, LeftOut{Routes: []string{"GET /form", readNote, setName}, Reason: "x"})
		}, nobody},
		"always the same login": {func(a *formApp, s *Spec) {
			for i, name := range []string{"anna", "ben"} {
				auth := a.with(a.start(name))
				s.Actors[i].Login = func() (Auth, error) { return auth, nil }
			}
		}, nobody},
		"signed in already": {func(a *formApp, _ *Spec) { a.stays = true }, "POST /login: the application signed nobody in then, and anna stayed signed in"},
		"no form for anna": {func(a *formApp, s *Spec) {
			a.csrf = "session"
			q := s.Requests[signingIn]
			q.Token = Token{From: loginForm, Field: "csrf"}
			s.Requests[signingIn] = q
			do := s.Target.do
			s.Target.do = func(r *http.Request) exchange {
				if _, live := a.signedIn(a.secretOf(r)); live && r.URL.Path == "/login" && r.Method == http.MethodGet {
					return exchange{status: 303, header: http.Header{"Location": {"/account"}}}
				}
				return do(r)
			}
			leaveOut(s, signingIn)
		}, "POST /login: the application signed nobody in then, and anna stayed signed in"},
	} {
		a := newFormApp(t, false)
		s := a.spec()
		tt.change(a, &s)
		r := check(s)
		if !r.green() || !slices.Equal(r.otherSession, []string{tt.want}) {
			t.Errorf("%s: want green, and the line %q:\n%s", name, tt.want, r)
		}
	}
	// A Login that is always the same is not put into the browser: the application may end it.
	a := newFormApp(t, false)
	s := a.spec()
	shared := a.start("anna")
	s.Actors[0].Login = func() (Auth, error) { return a.with(shared), nil }
	a.keeps = func(id string) bool { return id == shared }
	if r := check(s); a.sessions[shared].Sub != "anna" || !r.green() {
		t.Errorf("the login of anna was used:\n%s", r)
	}
}

func (a *formApp) html(format string, args ...any) func(http.ResponseWriter, *http.Request, string, int) {
	return func(w http.ResponseWriter, _ *http.Request, _ string, _ int) { _, _ = fmt.Fprintf(w, format, args...) }
}

// Every way to tell that an account exists.
func TestAccounts(t *testing.T) {
	type answer = func(w http.ResponseWriter, r *http.Request, name string, n int)
	text := func(w http.ResponseWriter, s string) { http.Error(w, s, http.StatusUnauthorized) }
	for name, tt := range map[string]struct {
		fails func(*formApp) answer
		want  string
	}{
		"status": {func(a *formApp) answer {
			return func(w http.ResponseWriter, _ *http.Request, name string, _ int) {
				http.Error(w, "no", map[bool]int{true: 401, false: 404}[name == a.account])
			}
		}, "differ in the status;"},
		"redirect": {func(a *formApp) answer {
			return func(w http.ResponseWriter, _ *http.Request, name string, _ int) {
				w.Header().Set("Location", map[bool]string{true: "/login?error=password", false: "/login?error=name"}[name == a.account])
				w.WriteHeader(http.StatusSeeOther)
			}
		}, "differ in the redirect;"},
		"cookie": {func(a *formApp) answer {
			return func(w http.ResponseWriter, _ *http.Request, name string, _ int) {
				if name == a.account {
					http.SetCookie(w, &http.Cookie{Name: "tried", Value: rand.Text()})
				}
				text(w, "no")
			}
		}, "differ in the names of the cookies;"},
		"body":       {func(a *formApp) answer { return a.says("wrong password", "wrong account") }, "differ in the body;"},
		"upper case": {func(a *formApp) answer { return a.says("Wrong name or password", "wrong name or password") }, "differ in the body;"},
		"length":     {func(a *formApp) answer { return a.says("wrong password", "there is no account of this name") }, "differ in the body;"},
		"page after the redirect": {func(a *formApp) answer {
			return func(w http.ResponseWriter, r *http.Request, name string, _ int) {
				id := rand.Text()
				a.flash[id] = map[bool]string{true: "wrong password", false: "wrong account"}[name == a.account]
				http.SetCookie(w, &http.Cookie{Name: "flash", Value: id})
				http.Redirect(w, r, "/login", http.StatusSeeOther)
			}
		}, "differ in the page after the redirect;"},
		"page after the redirect, by a key in its address": {func(a *formApp) answer {
			return func(w http.ResponseWriter, r *http.Request, name string, _ int) {
				id := rand.Text()
				a.flash[id] = map[bool]string{true: "wrong password", false: "wrong account"}[name == a.account]
				http.Redirect(w, r, "/login?message="+id, http.StatusSeeOther)
			}
		}, "differ in the page after the redirect;"},
		"locked": {func(a *formApp) answer {
			return func(w http.ResponseWriter, _ *http.Request, name string, n int) {
				if name == a.account && n > 5 {
					http.Error(w, "locked", http.StatusLocked)
					return
				}
				text(w, "no")
			}
		}, "after the form was sent 5 times, only the answers for the account that exists change, in the status, the body: the application locks an account that exists, and the answer says so"},
		"locked, in a longer text": {func(a *formApp) answer {
			return func(w http.ResponseWriter, _ *http.Request, name string, n int) {
				if name == a.account && n > 9 {
					text(w, "this account is locked, please write to us")
					return
				}
				text(w, "no")
			}
		}, "after the form was sent 9 times, only the answers for the account that exists change, in the body"},
		"locked with 429": {func(a *formApp) answer {
			return func(w http.ResponseWriter, _ *http.Request, name string, n int) {
				if name == a.account && n > 5 {
					http.Error(w, "no", http.StatusTooManyRequests)
					return
				}
				text(w, "no")
			}
		}, "after the form was sent 5 times, only the answers for the account that exists change, in the status"},
		"both locked, but at another time": {func(a *formApp) answer {
			return func(w http.ResponseWriter, _ *http.Request, name string, n int) {
				if n > map[bool]int{true: 3, false: 7}[name == a.account] {
					http.Error(w, "locked", http.StatusLocked)
					return
				}
				text(w, "no")
			}
		}, "after the form was sent 3 times, only the answers for the account that exists change, in the status, the body"},
		"both locked, but told apart before": {func(a *formApp) answer {
			return func(w http.ResponseWriter, _ *http.Request, name string, n int) {
				if n > 5 {
					text(w, "locked account")
					return
				}
				a.says("wrong password", "wrong account")(w, nil, name, n)
			}
		}, "differ in the body;"},
		"both locked in a longer text, but told apart before": {func(a *formApp) answer {
			return func(w http.ResponseWriter, _ *http.Request, name string, n int) {
				if n > 5 {
					text(w, "this account is locked, please write to us")
					return
				}
				a.says("wrong password", "wrong account")(w, nil, name, n)
			}
		}, "differ in the body;"},
		"tries that are left": {func(a *formApp) answer {
			return func(w http.ResponseWriter, _ *http.Request, name string, n int) {
				left := 20
				if name == a.account {
					left -= n
				}
				text(w, fmt.Sprintf("no, %d left", left))
			}
		}, "differ in the body;"},
		"next to a token and a clock": {func(a *formApp) answer {
			return func(w http.ResponseWriter, _ *http.Request, name string, _ int) {
				text(w, fmt.Sprintf("%s %s %s", rand.Text(), a.time.at, map[bool]string{true: "password", false: "account"}[name == a.account]))
			}
		}, "differ in the body;"},
	} {
		for _, csrf := range []string{"", "session"} {
			a := newFormApp(t, false)
			a.slow, a.csrf = 300*time.Millisecond, csrf
			a.fails = tt.fails(a)
			s := a.spec()
			s.Sessions = nil
			r := check(s)
			wantRepair(t, r)
			if !nothingBut(r, broken, knownAccount, signingIn) || !strings.Contains(r.String(), tt.want) || !strings.Contains(r.String(), "How long the answers took was not compared") {
				t.Errorf("%s, %q: want %q:\n%s", name, csrf, tt.want, r)
			}
			a.noTyped(t, r)
		}
	}
}

// Nothing of this tells whether the account exists.
func TestAccountsAlike(t *testing.T) {
	type answer = func(w http.ResponseWriter, r *http.Request, name string, n int)
	jsonText := func(s string) string { b, _ := json.Marshal(map[string]string{"name": s}); return string(b) }
	in := func(f func(name string) string) func(*formApp) answer {
		return func(*formApp) answer {
			return func(w http.ResponseWriter, _ *http.Request, name string, _ int) { _, _ = io.WriteString(w, f(name)) }
		}
	}
	to := func(f func(name string) string) func(*formApp) answer {
		return func(*formApp) answer {
			return func(w http.ResponseWriter, r *http.Request, name string, _ int) {
				http.Redirect(w, r, f(name), http.StatusSeeOther)
			}
		}
	}
	total := 0
	for name, fails := range map[string]func(*formApp) answer{
		"name in HTML":         in(func(s string) string { return `<input value="` + html.EscapeString(s) + `">` }),
		"name in JSON":         in(jsonText),
		"name in JSON in HTML": in(func(s string) string { return html.EscapeString(jsonText(s)) }),
		"name in a script": in(func(s string) string {
			return regexp.MustCompile(`[^a-zA-Z0-9]`).ReplaceAllStringFunc(s, func(c string) string { return fmt.Sprintf(`\x%02x`, c[0]) })
		}),
		"name in capitals":        in(strings.ToUpper),
		"name in small letters":   in(strings.ToLower),
		"name without its domain": in(func(s string) string { s, _, _ = strings.Cut(s, "@"); return "hello " + s }),
		"name behind stars": in(func(s string) string {
			local, host, _ := strings.Cut(s, "@")
			return local[:2] + "***" + local[len(local)-1:] + "@" + host
		}),
		"name in a redirect":       to(func(s string) string { return "/login?name=" + url.QueryEscape(s) }),
		"name in a path":           to(func(s string) string { return "/login/" + url.PathEscape(s) }),
		"name in a nested address": to(func(s string) string { return "/login?next=" + url.QueryEscape("/x?name="+url.QueryEscape(s)) }),
		"the account in a fixed text": func(a *formApp) answer {
			return a.html("no. Write to %s, or to ROOT", a.account)
		},
		"token": in(func(string) string { return `<input value="` + rand.Text() + `">` }),
		"request ID": func(a *formApp) answer {
			return func(w http.ResponseWriter, _ *http.Request, _ string, _ int) {
				_, _ = fmt.Fprintf(w, `{"error":"no","id":"req-%d"}`, len(a.posted))
			}
		},
		"clock": func(a *formApp) answer {
			return func(w http.ResponseWriter, _ *http.Request, _ string, _ int) { _, _ = fmt.Fprint(w, a.time.at) }
		},
		"counter": in(func(string) string { total++; return fmt.Sprintf("no, after %d", total) }),
		"random order": in(func(string) string {
			list := strings.Fields("one two three four")
			mathrand.Shuffle(len(list), func(i, j int) { list[i], list[j] = list[j], list[i] })
			return strings.Join(list, ", ")
		}),
		// As if by chance, but given here: each account gets answers of both lengths in any twelve tries.
		"random length": func(a *formApp) answer {
			return func(w http.ResponseWriter, _ *http.Request, name string, n int) {
				long := map[bool]string{true: "011010011001", false: "001101011100"}[name == a.account]
				_, _ = io.WriteString(w, strings.Repeat("a, ", 1+int(long[n%len(long)]-'0')))
			}
		},
		"cookie value": func(*formApp) answer {
			return func(w http.ResponseWriter, _ *http.Request, _ string, _ int) {
				http.SetCookie(w, &http.Cookie{Name: "tried", Value: rand.Text()})
			}
		},
		"cookie value of the account": func(*formApp) answer {
			return func(w http.ResponseWriter, _ *http.Request, name string, _ int) {
				http.SetCookie(w, &http.Cookie{Name: "tried", Value: mac(name)})
			}
		},
		"both locked": func(*formApp) answer {
			return func(w http.ResponseWriter, _ *http.Request, _ string, n int) {
				if n > 5 {
					http.Error(w, "locked", http.StatusLocked)
					return
				}
				http.Error(w, "no", http.StatusUnauthorized)
			}
		},
		"both locked, in a longer text": func(*formApp) answer {
			return func(w http.ResponseWriter, _ *http.Request, _ string, n int) {
				_, _ = io.WriteString(w, map[bool]string{true: "this name is locked, please write to us", false: "no"}[n > 5])
			}
		},
		"a clock in words": func(a *formApp) answer {
			start := a.time.at
			return func(w http.ResponseWriter, _ *http.Request, _ string, _ int) {
				_, _ = io.WriteString(w, []string{"morning", "noon", "evening", "night"}[min(3, int(a.time.at.Sub(start)/(8*time.Second)))])
			}
		},
		"a riddle for everybody": func(a *formApp) answer { // it begins between two requests of one round
			first := 0
			return func(w http.ResponseWriter, _ *http.Request, _ string, _ int) {
				first++
				_, _ = io.WriteString(w, map[bool]string{true: "are you human", false: "no"}[first > 9])
			}
		},
	} {
		a := newFormApp(t, false)
		a.account, a.slow = "O'Root+Ops&Co@example.test", 300*time.Millisecond
		a.fails = fails(a)
		s := a.spec()
		s.Sessions = nil
		r := check(s)
		if !r.green() || !slices.Contains(r.accountAlike, signingIn) {
			t.Errorf("%s: want green:\n%s", name, r)
		}
		a.noTyped(t, r)
	}
}

// The account gets up to twelve wrong passwords, in turn with an invented one of the same form, and the right one
// twice before.
func TestAccountsSent(t *testing.T) {
	a := newFormApp(t, false)
	a.account = "Anna.Smith-7@example.test"
	s := a.spec()
	s.Sessions = nil
	r := check(s)
	if !r.green() {
		t.Fatalf("want green:\n%s", r)
	}
	at := slices.IndexFunc(a.posted, func(p formTry) bool { return p.password == "" && p.name != a.account })
	sent := a.posted[at-1:] // what comes before belongs to other attacks
	reset := sent[:24]
	login := sent[24:]
	if len(login) != 26 {
		t.Fatalf("%d logins were sent", len(login))
	}
	form := regexp.MustCompile(`^An[a-z]{2}\.[A-Z][a-z]{4}-7@example\.test$`)
	wrong, right, last := 0, 0, ""
	for i, p := range login {
		switch {
		case p.password == rightWord:
			right++
			if i > 3 || p.name != a.account {
				t.Errorf("the right password was number %d", i)
			}
			continue
		case !regexp.MustCompile(`^[A-Z][a-z]{6}-[A-Z][a-z]{4}-\d$`).MatchString(p.password):
			t.Errorf("a wrong password has another form: %q", p.password)
		}
		if p.name == a.account {
			wrong++
		} else if !form.MatchString(p.name) || last != "" && p.name != last {
			t.Errorf("the invented account is %q, and was %q", p.name, last)
		} else {
			last = p.name
		}
	}
	if wrong != 12 || right != 2 {
		t.Errorf("%d wrong passwords and %d right ones for the account", wrong, right)
	}
	known := func(tries []formTry) string {
		out := ""
		for _, p := range tries {
			if p.password != rightWord {
				out += map[bool]string{true: "a", false: "b"}[p.name == a.account]
			}
		}
		return out
	}
	for name, tries := range map[string][]formTry{"reset": reset, "login": login} {
		if got := known(tries); got != strings.Repeat("abba", 6) {
			t.Errorf("%s: the order is %s", name, got)
		}
	}
	passwords := map[string]bool{}
	for _, p := range login {
		passwords[p.password] = true
	}
	if len(passwords) != 13 {
		t.Errorf("want a new wrong password in each round, got %d", len(passwords)-1)
	}
}

// Without a proof that the account exists, equal answers prove nothing.
func TestAccountsUndecided(t *testing.T) {
	code := func(path string, status int) func(*formApp, *Spec) {
		return func(a *formApp, s *Spec) {
			leaveOut(s, path) // for the ordinary attacks
			a.answer = func(r *http.Request) int {
				if r.Method+" "+r.URL.Path == path {
					return status
				}
				return 0
			}
		}
	}
	const unproven = "nothing shows that the account in AccountIn exists"
	left := func(f func(*formApp, *Spec)) func(*formApp, *Spec) {
		return func(a *formApp, s *Spec) {
			leaveOut(s, signingIn)
			f(a, s)
		}
	}
	for name, tt := range map[string]struct {
		change func(*formApp, *Spec)
		route  string
		want   string
	}{
		"no such account":  {left(func(a *formApp, _ *Spec) { a.account = "somebody@example.test" }), signingIn, unproven},
		"another password": {left(func(a *formApp, _ *Spec) { a.password = "another" }), signingIn, unproven},
		"no such account, and a clock": {left(func(a *formApp, _ *Spec) {
			a.account, a.slow = "somebody@example.test", 300*time.Millisecond
			a.fails = func(w http.ResponseWriter, _ *http.Request, _ string, _ int) { _, _ = fmt.Fprint(w, a.time.at) }
		}), signingIn, unproven},
		"no such account, and a slow clock": {left(func(a *formApp, _ *Spec) { // it only moves after the second round
			a.account, a.slow = "somebody@example.test", 7*time.Second
			a.fails = func(w http.ResponseWriter, _ *http.Request, _ string, _ int) {
				_, _ = io.WriteString(w, a.time.at.Format("15:04"))
			}
		}), signingIn, unproven},
		"no such account, and words by chance": {left(func(a *formApp, _ *Spec) { // the first four look like a difference
			a.account = "somebody@example.test"
			sent := -1
			a.fails = func(w http.ResponseWriter, _ *http.Request, _ string, _ int) {
				sent++
				yes := sent == 0 || sent == 3 || sent > 5 && sent%4 < 2
				_, _ = io.WriteString(w, map[bool]string{true: "good day", false: "welcome back"}[yes])
			}
		}), signingIn, unproven},
		"no such account, and tokens that begin alike": {left(func(a *formApp, _ *Spec) { // two for the right password, and two others for a wrong one
			a.account = "somebody@example.test"
			sent := -1
			a.fails = func(w http.ResponseWriter, _ *http.Request, _ string, _ int) {
				sent++
				row, n := 0, sent
				switch sent {
				case 0, 3:
					n = sent / 3
				case 1, 5:
					row, n = 1, sent/5
				}
				_, _ = io.WriteString(w, "no "+tokenAt(row, n))
			}
		}), signingIn, unproven},
		"rate limit for the right password": {left(func(a *formApp, s *Spec) {
			do := s.Target.do
			s.Target.do = func(r *http.Request) exchange {
				n := len(a.posted)
				out := do(r)
				if len(a.posted) > n && a.posted[n].password == rightWord {
					return exchange{status: 429, header: http.Header{}}
				}
				return out
			}
		}), signingIn, "the form has a rate limit"},
		"no token":            {left(func(a *formApp, _ *Spec) { a.csrf = "session" }), signingIn, unproven},
		"rate limit":          {code(signingIn, 429), signingIn, "the form has a rate limit"},
		"server error":        {code(signingIn, 500), signingIn, "the form ended in an error"},
		"reset: rate limit":   {code(resetting, 429), resetting, "the form has a rate limit"},
		"reset: server error": {code(resetting, 500), resetting, "the form ended in an error"},
		"reset: refused":      {code(resetting, 403), resetting, "the form was refused"},
		"reset: without Shows": {func(_ *formApp, s *Spec) {
			q := s.Requests[resetting]
			q.Shows = "done"
			s.Requests[resetting] = q
			leaveOut(s, resetting)
		}, resetting, "the form was refused"},
		"rate limit after a while": {func(a *formApp, _ *Spec) {
			sent := 0
			a.fails = func(w http.ResponseWriter, _ *http.Request, _ string, _ int) {
				if sent++; sent > 9 {
					http.Error(w, "no", http.StatusTooManyRequests)
					return
				}
				http.Error(w, "no", http.StatusUnauthorized)
			}
		}, signingIn, "raise the limit in the test"},
		"now and then a rate limit": {func(a *formApp, _ *Spec) {
			a.fails = func(w http.ResponseWriter, _ *http.Request, name string, n int) {
				if name == a.account && (n == 4 || n == 8) {
					http.Error(w, "no", http.StatusTooManyRequests)
					return
				}
				http.Error(w, "no", http.StatusUnauthorized)
			}
		}, signingIn, "raise the limit in the test"},
		"by chance for one": {func(a *formApp, _ *Spec) {
			a.fails = func(w http.ResponseWriter, _ *http.Request, name string, n int) {
				text := "no"
				if name == a.account && (n == 4 || n == 8) {
					text = "never"
				}
				http.Error(w, text, http.StatusUnauthorized)
			}
		}, signingIn, "cannot tell whether the answers for two accounts differ"},
		"captcha after the first try":  {captchaAfter(1, "wrong password", "wrong password"), signingIn, "only the first answers differ"},
		"captcha hides the difference": {captchaAfter(2, "wrong password", "no such account"), signingIn, "only the first answers differ"},
		"captcha of the same length":   {captchaAfter(1, "please try again", "please try again"), signingIn, "only the first answers differ"},
		"only the last answer": {func(a *formApp, _ *Spec) {
			a.fails = func(w http.ResponseWriter, _ *http.Request, name string, n int) {
				http.Error(w, map[bool]string{true: "never", false: "no"}[name == a.account && n == 12], http.StatusUnauthorized)
			}
		}, signingIn, "cannot tell whether the answers for two accounts differ"},
	} {
		a := newFormApp(t, false)
		s := a.spec()
		s.Sessions = nil
		tt.change(a, &s)
		r := check(s)
		if !nothingBut(r, inconclusive, "", tt.route) || !strings.Contains(r.String(), tt.want) || slices.Contains(r.accountAlike, tt.route) {
			t.Errorf("%s: want one INCONCLUSIVE with %q:\n%s", name, tt.want, r)
		}
		if late := strings.Contains(r.String(), "or it began too late to be sure"); late != (name == "only the last answer" || name == "by chance for one") {
			t.Errorf("%s: another reason:\n%s", name, r)
		}
		a.noTyped(t, r)
	}
}

// captchaAfter lets everybody solve a captcha after some wrong passwords, whoever sent them.
func captchaAfter(limit int, known, unknown string) func(*formApp, *Spec) {
	return func(a *formApp, _ *Spec) {
		n := 0
		a.fails = func(w http.ResponseWriter, _ *http.Request, name string, _ int) {
			n++
			text := map[bool]string{true: known, false: unknown}[name == a.account]
			if n > limit {
				text = "solve this riddle"
			}
			http.Error(w, text, http.StatusUnauthorized)
		}
	}
}

// Wherever a captcha for everybody begins, that is no difference between two accounts.
func TestAccountsCaptcha(t *testing.T) {
	for limit := range 26 {
		a := newFormApp(t, false)
		s := a.spec()
		s.Sessions = nil
		leaveOut(&s, signingIn) // so that the first wrong password belongs to this attack
		captchaAfter(limit, "wrong password", "wrong password")(a, &s)
		r := check(s)
		if unsure := limit == 1 || limit == 23; r.count(broken) > 0 || r.green() == unsure {
			t.Errorf("after %d: want INCONCLUSIVE only after 1 and 23:\n%s", limit, r)
		}
	}
}

// The names of the fields are escaped in a form.
func TestAccountsEscapedField(t *testing.T) {
	a := newFormApp(t, false)
	a.fails = a.says("wrong password", "no such account")
	s := a.spec()
	s.Sessions = nil
	leaveOut(&s, signingIn)
	s.Requests[signingIn] = Request{Body: Form(url.Values{"user[name]": {a.account}, "user[password]": {rightWord}}), AccountIn: "user[name]", PasswordIn: "user[password]"}
	do := s.Target.do
	s.Target.do = func(r *http.Request) exchange {
		if r.Method+" "+r.URL.Path == signingIn {
			_ = r.ParseForm()
			for _, field := range []string{"name", "password"} {
				r.PostForm.Set(field, r.PostForm.Get("user["+field+"]"))
			}
			r.Form = r.PostForm
		}
		return do(r)
	}
	if r := check(s); !nothingBut(r, broken, knownAccount, signingIn) || !strings.Contains(r.String(), "differ in the body;") {
		t.Errorf("want it found:\n%s", r)
	}
}

// A form without a password: the difference is found, and otherwise the report says what is not proven.
func TestAccountsReset(t *testing.T) {
	for name, tt := range map[string]struct {
		reset func(a *formApp) func(http.ResponseWriter, *http.Request, string)
		want  string // empty means green
	}{
		"another text": {func(a *formApp) func(http.ResponseWriter, *http.Request, string) {
			return func(w http.ResponseWriter, _ *http.Request, name string) {
				_, _ = io.WriteString(w, map[bool]string{true: "a mail is on its way", false: "never heard of you"}[name == a.account])
			}
		}, "differ in the body;"},
		"a registration that then has a limit": {func(a *formApp) func(http.ResponseWriter, *http.Request, string) {
			taken := map[string]bool{}
			return func(w http.ResponseWriter, _ *http.Request, name string) {
				_, _ = io.WriteString(w, map[bool]string{true: "taken", false: "look into your mail, please"}[name == a.account || taken[name]])
				taken[name] = true
			}
		}, "differ in the body;"},
		"a registration": {func(a *formApp) func(http.ResponseWriter, *http.Request, string) {
			taken := map[string]bool{}
			return func(w http.ResponseWriter, _ *http.Request, name string) {
				if name == a.account || taken[name] {
					http.Error(w, "taken", http.StatusConflict)
				}
				taken[name] = true
			}
		}, "differ in the status, the body;"},
		"a mail to one only": {func(a *formApp) func(http.ResponseWriter, *http.Request, string) {
			sent := 0
			return func(w http.ResponseWriter, _ *http.Request, name string) {
				if name == a.account {
					sent++
				}
				_, _ = io.WriteString(w, map[bool]string{true: "please wait", false: "look into your mail"}[name == a.account && sent > 6])
			}
		}, "only the answers for the account that exists change, in the body. How long"},
		"a page of another host": {func(*formApp) func(http.ResponseWriter, *http.Request, string) {
			return func(w http.ResponseWriter, r *http.Request, _ string) {
				http.Redirect(w, r, "https://elsewhere.test/login", http.StatusSeeOther)
			}
		}, ""},
		"a page that Routes lacks": {func(*formApp) func(http.ResponseWriter, *http.Request, string) {
			return func(w http.ResponseWriter, r *http.Request, _ string) {
				http.Redirect(w, r, "/nowhere/at/all", http.StatusSeeOther)
			}
		}, ""},
	} {
		a := newFormApp(t, false)
		a.reset = tt.reset(a)
		s := a.spec()
		leaveOut(&s, resetting)
		r := check(s)
		if tt.want != "" {
			wantRepair(t, r)
			if !nothingBut(r, broken, knownAccount, resetting) || !strings.Contains(r.String(), tt.want) || strings.Contains(r.String(), "wrong password") || strings.Contains(r.String(), "locks an account") {
				t.Errorf("%s: want %q:\n%s", name, tt.want, r)
			}
			continue
		}
		if !r.green() || !strings.Contains(r.String(), "A message there was not seen:\n  POST /reset\n") {
			t.Errorf("%s: want green, and a line:\n%s", name, r)
		}
	}
}

// The text in Shows may be on the page after the redirect.
func TestAccountsShownAfterRedirect(t *testing.T) {
	for shows, green := range map[string]bool{"look into your mail": true, "done": false} {
		a := newFormApp(t, false)
		a.reset = func(w http.ResponseWriter, r *http.Request, _ string) {
			id := rand.Text()
			a.flash[id] = "look into your mail"
			http.SetCookie(w, &http.Cookie{Name: "flash", Value: id})
			http.Redirect(w, r, "/login", http.StatusSeeOther)
		}
		s := a.spec()
		q := s.Requests[resetting]
		q.Shows = shows
		s.Requests[resetting] = q
		leaveOut(&s, resetting)
		if r := check(s); r.green() != green || !green && !nothingBut(r, inconclusive, "", resetting) {
			t.Errorf("%q: want green %v:\n%s", shows, green, r)
		}
	}
}

// The lock comes last: every other verdict is the same, whatever happens to the account.
func TestAccountsComeLast(t *testing.T) {
	for kind, token := range bothKinds {
		run := func(change func(*formApp, *Spec)) (*formApp, *report) {
			a := newFormApp(t, token)
			base := a.loginApp.spec().Sessions[0]
			base.SignIn = signingIn
			s := a.spec()
			s.Sessions = []Session{base}
			s.LeftOut = []LeftOut{{Routes: []string{logout, password}, Reason: "x"}}
			change(a, &s)
			return a, checkAndCut(s, &a.calls)
		}
		lock := func(a *formApp, _ *Spec) {
			locked := false
			a.fails = func(w http.ResponseWriter, _ *http.Request, name string, n int) {
				if locked = locked || name == a.account && n >= 5; locked && name == a.account {
					a.users["root"].disabled = true // nobody gets in any more, with old logins either
				}
				http.Error(w, "wrong name or password", http.StatusUnauthorized)
			}
		}
		without := func(a *formApp, s *Spec) {
			lock(a, s)
			for _, route := range []string{signingIn, resetting} {
				q := s.Requests[route]
				q.AccountIn, q.PasswordIn = "", ""
				s.Requests[route] = q
			}
		}
		a, with := run(lock)
		b, old := run(without)
		if !a.users["root"].disabled || b.users["root"].disabled {
			t.Fatalf("%s: the lock did not work", kind)
		}
		if len(a.calls) <= len(b.calls) || !slices.Equal(a.calls[:len(b.calls)], b.calls) {
			t.Errorf("%s: something else was sent before the last attack", kind)
			continue
		}
		for _, c := range a.calls[len(b.calls):] {
			if !slices.Contains([]string{loginForm, signingIn, resetting, account}, c) {
				t.Errorf("%s: %s after the last attack began", kind, c)
			}
		}
		if !with.green() || !old.green() {
			t.Errorf("%s: want both green:\n%s\n%s", kind, with, old)
		}
		for _, p := range a.Routes() {
			more := map[string]int{signingIn: 1, resetting: 1}[p]
			if with.heldOn[p] != old.heldOn[p]+more {
				t.Errorf("%s: %s held %d times, and %d without AccountIn", kind, p, with.heldOn[p], old.heldOn[p])
			}
		}
		// The order of the attacks on logins.
		var order []string
		for _, c := range b.calls[slices.Index(b.calls, "NewUser"):] {
			if slices.Contains([]string{password, "Disable", "TakeRole", signingIn, logout}, c) {
				note(&order, c)
			}
		}
		if want := []string{password, "Disable", "TakeRole", signingIn, logout}; !slices.Equal(order, want) {
			t.Errorf("%s: the order is %q", kind, order)
		}
	}
}

func TestLoginInvalid(t *testing.T) {
	request := func(change func(*Request)) func(*Spec) {
		return func(s *Spec) {
			q := s.Requests[signingIn]
			change(&q)
			s.Requests[signingIn] = q
		}
	}
	name := func(text string) func(*Spec) {
		return request(func(q *Request) { q.Body = Form(url.Values{"name": {text}, "password": {"x"}}) })
	}
	for title, tt := range map[string]struct {
		change func(*Spec)
		want   string
	}{
		"unknown SignIn":   {func(s *Spec) { s.Sessions[0].SignIn = "POST /signin" }, "SignIn names a route that Routes does not list: POST /signin"},
		"no method":        {func(s *Spec) { s.Sessions[0].SignIn = "/login" }, "SignIn must be a method and a path"},
		"one form for two": {func(s *Spec) { s.Sessions = append(s.Sessions, Session{Actor: "anna", SignIn: "POST  /login"}) }, "another entry has the same SignIn"},
		"only PasswordIn":  {request(func(q *Request) { q.AccountIn = "" }), "PasswordIn needs AccountIn"},
		"the same field":   {request(func(q *Request) { q.PasswordIn = "name" }), "are the same field"},
		"no such field":    {request(func(q *Request) { q.AccountIn = "Name" }), "AccountIn names a field that is no text in the Body"},
		"no such password": {request(func(q *Request) { q.PasswordIn = "secret" }), "PasswordIn names a field that is no text in the Body"},
		"a number":         {request(func(q *Request) { q.Body = JSON(map[string]any{"name": 12345, "password": "x"}) }), "AccountIn names a field that is no text"},
		"inside another": {request(func(q *Request) {
			q.Body = JSON(map[string]any{"user": map[string]string{"name": "anna"}, "password": "x"})
		}), "AccountIn names a field that is no text"},
		"no Body":           {request(func(q *Request) { q.Body = Body{} }), "AccountIn names a field that is no text"},
		"other Body":        {request(func(q *Request) { q.Body = Body{ContentType: "text/plain", Data: "name=anna"} }), "AccountIn names a field that is no text"},
		"empty":             {name(""), "AccountIn names a field that is no text"},
		"marker":            {name("x" + Marker), "must hold the text itself"},
		"key":               {name("{user}"), "must hold the text itself"},
		"short name":        {name("a1@example.test"), "needs a longer name"},
		"GET":               {func(s *Spec) { s.Requests[loginForm] = s.Requests[signingIn] }, "Requests of GET /login cannot be used AccountIn is about the body"},
		"not in Routes":     {func(s *Spec) { s.Requests["POST /signin"] = s.Requests[signingIn] }, "Routes does not list the route"},
		"a key without one": {func(s *Spec) { s.Requests["/login"] = s.Requests[signingIn] }, "AccountIn is about the body"},
	} {
		a := newFormApp(t, false)
		s := a.spec()
		tt.change(&s)
		r := check(s)
		if text := strings.Join(strings.Fields(r.String()), " "); r.count(inconclusive) != 1 || !strings.Contains(strings.ReplaceAll(text, " reason: ", " "), tt.want) || len(a.calls) > 0 {
			t.Errorf("%s: %d calls, want %q:\n%s", title, len(a.calls), tt.want, r)
		}
	}
}

// The routes of a login may be left out, and only their own attacks then open them.
func TestLoginLeftOut(t *testing.T) {
	a := newFormApp(t, false)
	s := a.spec()
	leaveOut(&s, signingIn)
	leaveOut(&s, resetting)
	loginFaults[keptSession](a)
	loginFaults[knownAccount](a)
	r := check(s)
	if r.count(broken) != 2 || r.count(inconclusive) > 0 || !strings.Contains(r.String(), signingIn+" (but the attacks on logins used it, as Sessions or AccountIn says)") {
		t.Errorf("want both findings, and a remark:\n%s", r)
	}
	// Only SignIn asks for the entry in Requests.
	a = newFormApp(t, false)
	s = a.spec()
	leaveOut(&s, signingIn)
	s.Requests[signingIn] = Request{Body: s.Requests[signingIn].Body}
	if r := check(s); !r.green() {
		t.Errorf("want green:\n%s", r)
	}
	for route, want := range map[string]int{signingIn: 2, resetting: 0, account: 0} {
		a := newFormApp(t, false)
		loginFaults[keptSession](a)
		loginFaults[knownAccount](a)
		if r := checkOnly(a.spec(), map[string]bool{route: true}, false); r.count(broken) != want {
			t.Errorf("%s alone: want %d findings:\n%s", route, want, r)
		}
	}
}

func TestLoginNotSet(t *testing.T) {
	const title = "Not checked whether an answer tells that an account exists. Set\nRequest.AccountIn on the login form:\n"
	a := newFormApp(t, false)
	s := a.spec()
	for _, route := range []string{signingIn, resetting} {
		q := s.Requests[route]
		q.AccountIn, q.PasswordIn = "", ""
		s.Requests[route] = q
	}
	if r := check(s); !r.green() || !strings.Contains(r.String(), title+"  POST /login\n") || !slices.Equal(sorted(r.notTried...), sorted(afterLogout, afterExpire, afterDisable, afterTakeRole, afterOthers, knownAccount, withoutRightCode, foreignCode, foreignHostAnswered, limitOverrun, secretInLog, slowHeaders, slowBody, slowAnswer, idleClient)) {
		t.Errorf("want green, and a line:\n%v\n%s", r.notTried, r)
	}
	s.Sessions = nil
	if r := check(s); !r.green() || !strings.Contains(r.String(), title+"  no entry in Requests has it\n") {
		t.Errorf("want green, and a line:\n%s", r)
	}
}

func sorted(s ...string) []string { slices.Sort(s); return s }

func provingLogins(proofs ...Proof) func(t *testing.T) {
	return func(t *testing.T) {
		ProveRoutes(t, func(t *testing.T, off string) Spec {
			a := newFormApp(t, false)
			a.trace, a.csrf = &Trace{}, "session"
			if fault := map[string]string{"new": keptSession, "answer": knownAccount}[off]; fault != "" {
				loginFaults[fault](a)
			}
			a.anyNote = off == "note"
			s := a.spec()
			leaveOut(&s, signingIn)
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
	rest := Proof{Unproven: "not what this case is about", Routes: []string{account, usersNow, "GET /form", readNote, setName, loginForm, resetting}}
	all := []Proof{
		{Defence: "new", Routes: []string{signingIn}, Runs: []string{"new"}},
		{Defence: "answer", Routes: []string{signingIn}, Runs: []string{"answer"}},
		rest,
	}
	add("session, login form", true, []string{"\nGUARDED  new:", keptSession + "  " + signingIn, "\nGUARDED  answer:", knownAccount + "  " + signingIn},
		[]string{"UNGUARDED", "UNPROVEN"}, provingLogins(all...))
	add("session, login form without a proof", false, []string{"UNPROVEN", `"` + signingIn + `"`}, []string{"UNGUARDED"}, provingLogins(
		Proof{Defence: "note", Routes: []string{readNote}}, Proof{Unproven: rest.Unproven, Routes: without(rest.Routes, []string{readNote})}))
	add("session, login form, nothing taken out", false, []string{"UNGUARDED  nothing:", signingIn}, []string{"\nGUARDED"},
		provingLogins(Proof{Defence: "nothing", Routes: []string{signingIn}}, rest))
}

func TestLoginAcceptedAndStored(t *testing.T) {
	inFolder(t)
	for id, fault := range loginFaults {
		forget(t)
		build := func(faulty bool) (*formApp, Spec) {
			a := newFormApp(t, false)
			if faulty {
				fault(a)
			}
			return a, a.spec()
		}
		who := map[string]string{keptSession: "root", knownAccount: Anonymous}[id]
		_, s := build(true)
		found := check(s)
		_, s = build(true)
		s.Exceptions = []Exception{{Route: signingIn, ID: id, Evidence: evidenceOf(found, id), Actors: []string{who}, Reason: "soon", Until: "2999-01-01"}}
		if r := check(s); !r.green() || len(r.accepted) != 1 {
			t.Errorf("%s: the exception does not fit:\n%s", id, r)
		}
		base, snap := "testdata/"+id+".json", "testdata/snap"+id+".json"
		_, s = build(true)
		s.Baseline = base
		runFiles(t, s, baselineKind)
		a, s := build(true)
		s.Baseline = base
		if r := runFiles(t, s, ""); !r.green() || len(r.inBaseline) != 1 {
			t.Errorf("%s: the baseline does not fit:\n%s", id, r)
		}
		text := readText(t, base)
		for _, secret := range append(slices.Clone(a.secrets), rightWord, a.account) {
			if strings.Contains(text, secret) {
				t.Errorf("%s: the baseline has a login or an account", id)
			}
		}
		_, s = build(false)
		s.Snapshot = snap
		runFiles(t, s, snapshotKind)
		_, s = build(false)
		s.Snapshot = snap
		if r := runFiles(t, s, ""); !r.green() {
			t.Errorf("%s: the snapshot differs from run to run:\n%s", id, r)
		}
	}
}

// Whoever has a baseline has to learn the two attacks only after setting the fields.
func TestLoginUpgrade(t *testing.T) {
	inFolder(t)
	onDay(t, "2027-01-01 12:00:00")
	a := newFormApp(t, false)
	a.anyNote = true
	s := a.spec()
	full := s.Requests[signingIn]
	s.Requests[signingIn], s.Requests[resetting] = Request{Body: full.Body}, Request{Body: s.Requests[resetting].Body}
	s.Sessions = nil
	s.Baseline = "testdata/old.json"
	old := slices.DeleteFunc(activeAttacks(), func(id string) bool { return attackByID(id).Since == thirdRelease })
	writeText(t, s.Baseline, baseline{baselineAbout, 1, "2026-12-25", "2027-12-25", old, []baselineEntry{{Finding: foreignObject, Route: readNote, Actors: []string{"anna", "ben", "root"}}}}.String())
	if r := runFiles(t, s, ""); !r.green() {
		t.Errorf("want green:\n%s", r)
	}
	for id, change := range map[string]func(*Spec){
		keptSession:  func(s *Spec) { s.Sessions = []Session{{Actor: "root", SignIn: signingIn}} },
		knownAccount: func(s *Spec) { s.Sessions = nil; s.Requests[signingIn] = full },
	} {
		change(&s)
		r := runFiles(t, s, "")
		other := map[string]string{keptSession: knownAccount, knownAccount: keptSession}[id]
		if id == keptSession {
			s.Requests[signingIn] = Request{Body: full.Body}
			r = runFiles(t, s, "")
		}
		if len(r.findings) != 1 || !strings.Contains(r.String(), "attacks that the baseline does not know") || !strings.Contains(r.String(), id) || strings.Contains(r.String(), other) {
			t.Errorf("%s: got\n%s", id, r)
		}
	}
}

// The names of accounts and the session IDs that are invented have the form of the real ones.
func TestInvented(t *testing.T) {
	r := &runner{spec: Spec{Actors: []Actor{{Name: "ann"}, {Name: "x", User: "bob7"}}}}
	for name, form := range map[string]string{
		"anna@example.test":        `^a[a-z]{3}@example\.test$`,
		"Anna.Smith-7@Example.Com": `^An[a-z]{2}\.[A-Z][a-z]{4}-7@Example\.Com$`,
		"bob":                      `^[a-z]{3}$`,
		`CORP\anna.smith`:          `^CORP\\an[a-z]{2}\.[a-z]{4}h$`,
		"36201234567":              `^36\d{8}7$`,
		"árvíztűrő@example.test":   `^ár[a-z]í[a-z]{2}ű[a-z]ő@example\.test$`,
	} {
		for range 50 {
			got, ok := r.inventAccount(name)
			if !ok || got == name || len(got) != len(name) || !regexp.MustCompile(form).MatchString(got) {
				t.Fatalf("%s: got %q, %v", name, got, ok)
			}
		}
	}
	for _, name := range []string{"", "ab", "@example.test", "a1@example.test", "éééé"} {
		if got, ok := r.inventAccount(name); ok {
			t.Errorf("%q: got %q", name, got)
		}
	}
	// Whoever takes part is never invented.
	r.spec.Actors = nil
	for i := range 1000 {
		if i != 555 {
			r.spec.Actors = append(r.spec.Actors, Actor{Name: fmt.Sprint(i), Sees: fmt.Sprintf("%03d@Example.test", i)})
		}
	}
	for range 20 {
		if got, ok := r.inventAccount("123@example.test"); ok && got != "555@example.test" {
			t.Fatalf("got the account %s of an actor", got)
		}
	}

	for _, tt := range []struct{ value, another, form string }{
		{"4f3a9c0d4f3a9c0d", "", `^[0-9a-f]{16}$`},
		{"4F3A9C0D-4F3A", "", `^[0-9A-F]{8}-[0-9A-F]{4}$`},
		{"s%3Aabcz1234.xyz", "", `^[a-z]%3A[a-z]{4}\d{4}\.[a-z]{3}$`},
		{"v2.abcdefghijk", "v2.zyxwvutsrqp", `^v2\.[a-z]{11}$`},
		{"abc123xyz", "abc123xyz", `^[a-z]{3}\d{3}[a-z]{3}$`},
		{"--", "", `^ghx`},
	} {
		if got := inventID(tt.value, tt.another); got == tt.value || !regexp.MustCompile(tt.form).MatchString(got) {
			t.Errorf("%s: got %q", tt.value, got)
		}
	}
}

// One letter is one answer.
func TestDiffersInTurnPlace(t *testing.T) {
	for _, tt := range []struct {
		a, b string
		want difference
	}{
		{"xxxxxxxxxxxx", "xxxxxxxxxxxx", difference{comparison: alike}},
		{"xxxxxxxxxxxx", "yyyyyyyyyyyy", difference{comparison: different}},
		{"xxxxxyyyyyyy", "xxxxxxxxxxxx", difference{comparison: different, since: 5}},
		{"xxxxxxxxxxxx", "xyyyyyyyyyyy", difference{comparison: different, since: 1, second: true}},
		{"xxxxxxxxxxyy", "xxxxxxxxxxxx", difference{comparison: different, since: 10}},
		{"xxxxxxxxxxxy", "xxxxxxxxxxxx", difference{comparison: unclear}},
		{"xxxyxxxxxxxx", "xxxxxxxxxxxx", difference{comparison: unclear}},
		{"xxxxxyyyyyyy", "zzzzzzzzzzzz", difference{comparison: different}},
		{"xxxxxyyyyyyy", "xxxxxyyyyyyy", difference{comparison: alike}},
		{"xxxxxyyyyyyy", "xxxxxxyyyyyy", difference{comparison: alike}},
		{"xxxxxyyyyyyy", "xxxxxxxyyyyy", difference{comparison: different, since: 5}},
		{"xxxxxxxyyyyy", "xxxxxyyyyyyy", difference{comparison: different, since: 5, second: true}},
		{"xxxxxyyyyyyy", "zzzzzyyyyyyy", difference{comparison: different}},
		{"xxxxxyyyyyyy", "yyyyyxxxxxxx", difference{comparison: alike}}, // by chance
		{"abcdefghijkl", "mnopqrstuvwx", difference{comparison: alike}},
		{"xyyyyyyyyyyy", "yyyyyyyyyyyy", difference{comparison: unclear, first: true}},
		{"xyyyyyyyyyyy", "zyyyyyyyyyyy", difference{comparison: unclear, first: true}},
		{"yyyyyyyyyyyy", "xyyyyyyyyyyy", difference{comparison: different, second: true}}, // a registration
		{"xyyyyyzzzzzz", "yyyyyyzzzzzz", difference{comparison: alike}},
	} {
		if got := placeInTurn(strings.Split(tt.a, ""), strings.Split(tt.b, "")); got != tt.want {
			t.Errorf("%s and %s: got %v, want %v", tt.a, tt.b, got, tt.want)
		}
	}
}

// If only the first answer differs, a time in it is a clock. Other words are not, nor is another length.
func TestDiffersInTurnFirst(t *testing.T) {
	for first, want := range map[string]comparison{"no at 10:41": alike, "yes at 10:42": unclear, "yes at 10:41": unclear, "no": unclear, "no at 10:42": alike} {
		var a, b [][]string
		for i := range surely {
			a = append(a, piece.FindAllString(map[bool]string{true: first, false: "no at 10:42"}[i == 0], -1))
			b = append(b, piece.FindAllString("no at 10:42", -1))
		}
		if got := differsInTurn(a, b); got.comparison != want || got.first != (want == unclear) {
			t.Errorf("%s: got %v, want %v", first, got, want)
		}
	}
}

// Texts that change by chance in both groups are no difference, with any number of them.
func TestDiffersInTurnByChance(t *testing.T) {
	wrong, unsure := 0, 0
	const runs = 20000
	for range runs {
		a, b := make([][]string, surely), make([][]string, surely)
		for _, g := range [][][]string{a, b} {
			for i := range g {
				g[i] = []string{"no", []string{"yes", "never"}[mathrand.IntN(2)]}
			}
		}
		switch differsInTurn(a, b).comparison {
		case different:
			wrong++
		case unclear:
			unsure++
		}
	}
	if wrong > 5 || unsure > runs/500 {
		t.Errorf("%d of %d are a difference, and %d unclear", wrong, runs, unsure)
	}
}

// Whether the right password got another answer. All lists the answers to every wrong one.
func TestAnswersApart(t *testing.T) {
	type answers = func(n int) string
	same := func(s string) answers { return func(int) string { return s } }
	glued := func(row int, s string) answers { return func(n int) string { return s + tokenAt(row, n) } }
	for name, tt := range map[string]struct {
		good, wrong answers
		want        bool
	}{
		"the same":                  {same("no"), same("no"), false},
		"another text":              {same("welcome"), same("no"), true},
		"another length":            {same("welcome back"), same("no"), true},
		"tokens that begin alike":   {glued(0, ""), glued(1, ""), false},
		"another text and a token":  {glued(0, "welcome "), glued(1, "no "), true},
		"another text in the token": {glued(0, "welcome-"), glued(1, "no-"), true},
		"the same text in it":       {glued(0, "no-"), glued(1, "no-"), false},
		"both locked afterwards":    {same("welcome"), func(n int) string { return map[bool]string{true: "locked", false: "no"}[n > 5] }, true},
		"locked with a longer text": {glued(0, "welcome-"), func(n int) string {
			return map[bool]string{true: "too many tries", false: "no-" + tokenAt(1, n)}[n > 5]
		}, true},
	} {
		var good, wrong [][]string
		for n := range 2 {
			good = append(good, piece.FindAllString(tt.good(n), -1))
		}
		for n := range 2 * surely {
			wrong = append(wrong, piece.FindAllString(tt.wrong(n), -1))
		}
		if got := answersApart(good, wrong[:2], wrong); got != tt.want {
			t.Errorf("%s: got %v", name, got)
		}
	}
}

// The login form is left out for the ordinary attacks, so only SignIn sees the session cookie.
func TestLoginCookieFlags(t *testing.T) {
	for name, tt := range map[string]struct {
		flags, id string
		change    func(*formApp, *Spec)
	}{
		"all flags":                {"; HttpOnly; Secure; SameSite=Lax", "", nil},
		"a script can read it":     {"; Secure; SameSite=Lax", cookieScript, nil},
		"no SameSite":              {"; HttpOnly; Secure", cookieSameSite, nil},
		"no Secure":                {"; HttpOnly; SameSite=Lax", cookieSecure, func(_ *formApp, s *Spec) { s.Target = s.Target.WithHTTPS() }},
		"no Secure, without HTTPS": {"; HttpOnly; SameSite=Lax", "", nil},
		"skipped":                  {"", "", func(_ *formApp, s *Spec) { s.skip(Cookies, "the old client") }},
		"also a kept session":      {"; Secure; SameSite=Lax", cookieScript, func(a *formApp, _ *Spec) { a.gives, a.keeps = true, func(string) bool { return true } }},
	} {
		a := newFormApp(t, false)
		s := a.spec()
		s.NotChecked = []NotChecked{{Headers, "x"}}
		leaveOut(&s, signingIn)
		do := s.Target.do
		s.Target.do = func(r *http.Request) exchange {
			out := do(r)
			if set := out.header.Values("Set-Cookie"); r.Method+" "+r.URL.Path == signingIn && len(set) > 0 {
				value, _, _ := strings.Cut(set[0], ";")
				out.header.Set("Set-Cookie", value+"; Path=/"+tt.flags)
				out.header.Add("Set-Cookie", "theme=dark") // no session
			}
			return out
		}
		if tt.change != nil {
			tt.change(a, &s)
		}
		r := check(s)
		found := slices.DeleteFunc(slices.Clone(r.findings), func(f *finding) bool { return f.id == keptSession })
		if tt.id == "" && len(found) > 0 || tt.id != "" && (len(found) != 1 || found[0].id != tt.id || found[0].route != signingIn) {
			t.Errorf("%s: want %q:\n%s", name, tt.id, r)
		}
		if len(r.cookieUnseen) > 0 || slices.Contains(r.notSecure, signingIn) != strings.Contains(name, "without HTTPS") {
			t.Errorf("%s: the lists are wrong:\n%s", name, r)
		}
		a.noTyped(t, r)
	}
}

// Some applications answer every request with an unknown session cookie with an error. Then nobody can plant
// one, and that is no reason to fail. But a real fault next to it is found, and a limit is no refusal.
func TestLoginRefusesInvented(t *testing.T) {
	unknown := func(a *formApp, r *http.Request) bool {
		visitor, live := a.known(a.secretOf(r))
		return a.secretOf(r) != "" && !visitor && !live
	}
	forLogin := func(status int) func(*formApp, *http.Request) int {
		return func(a *formApp, r *http.Request) int {
			if unknown(a, r) && r.Method+" "+r.URL.Path == signingIn {
				return status
			}
			return 0
		}
	}
	forAll := func(status int) func(*formApp, *http.Request) int {
		return func(a *formApp, r *http.Request) int {
			if unknown(a, r) {
				return status
			}
			return 0
		}
	}
	// after begins to refuse everybody with the first login that has an unknown cookie.
	after := func(status int) func(*formApp, *http.Request) int {
		began := false
		return func(a *formApp, r *http.Request) int {
			if began = began || unknown(a, r) && r.Method+" "+r.URL.Path == signingIn; began && r.Method+" "+r.URL.Path == signingIn {
				return status
			}
			return 0
		}
	}
	const listed, unsure = "listed", "unsure"
	for name, tt := range map[string]struct {
		answer func(*formApp, *http.Request) int
		change func(*formApp)
		want   string
	}{
		"400":                       {forLogin(400), nil, listed},
		"403":                       {forLogin(403), nil, listed},
		"500":                       {forLogin(500), nil, listed},
		"500 on every page":         {forAll(500), nil, listed},
		"500 on the page of a form": {forAll(500), func(a *formApp) { a.csrf = "session" }, listed},
		"429":                       {forLogin(429), nil, unsure},
		"503":                       {forLogin(503), nil, unsure},
		"504":                       {forLogin(504), nil, unsure},
		"504 on every page":         {forAll(504), nil, unsure},
		"403 for all from then on":  {after(403), nil, unsure},
		"500 for all from then on":  {after(500), nil, unsure},
		"keeps the session of another user": {forLogin(500), func(a *formApp) {
			a.keeps = func(id string) bool { _, live := a.known(id); return live }
		}, keptSession},
		"keeps the session of a visitor": {forAll(500), func(a *formApp) {
			a.gives, a.keeps = true, func(id string) bool { visitor, _ := a.known(id); return visitor }
		}, keptSession},
	} {
		a := newFormApp(t, false)
		if tt.change != nil {
			tt.change(a)
		}
		s := a.spec()
		q := s.Requests[signingIn]
		q.AccountIn, q.PasswordIn = "", ""
		s.Requests[signingIn] = q
		a.answer = func(r *http.Request) int { return tt.answer(a, r) }
		r := check(s)
		switch tt.want {
		case listed:
			if !r.green() || !slices.Equal(r.refusesInvented, []string{signingIn}) {
				t.Errorf("%s: want green and a line:\n%s", name, r)
			}
		case unsure:
			if r.count(broken) > 0 || r.count(inconclusive) == 0 || len(r.refusesInvented) > 0 {
				t.Errorf("%s: want INCONCLUSIVE:\n%s", name, r)
			}
		default:
			if !nothingBut(r, broken, tt.want, signingIn) {
				t.Errorf("%s: want only %s:\n%s", name, tt.want, r)
			}
		}
		a.noTyped(t, r)
	}

	// The login signs in with an invented value after all, although the answer is an error.
	a := newFormApp(t, false)
	a.keeps = func(string) bool { return true }
	s := a.spec()
	do := s.Target.do
	s.Target.do = func(r *http.Request) exchange {
		bad := unknown(a, r) && r.Method+" "+r.URL.Path == signingIn
		if out := do(r); !bad {
			return out
		}
		return exchange{status: 500, header: http.Header{}}
	}
	if r := check(s); !nothingBut(r, broken, keptSession, signingIn) {
		t.Errorf("want it found behind the error:\n%s", r)
	}
}
