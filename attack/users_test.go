package attack

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
)

// logins adds weaker logins of anna and ben to the documents: a token that
// may only read, and a login before the second factor. X-Login says which.
type logins struct {
	*tiny
	tokenWrites bool // the hole: a read token may write
	halfReads   bool // the hole: the second factor is not needed
}

func (a *logins) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch kind := r.Header.Get("X-Login"); {
	case r.URL.Path == "/token" && kind == "read token", r.URL.Path == "/half" && kind == "half":
		_, _ = fmt.Fprintf(w, "I am %s!", who(r))
	case r.URL.Path == "/token" || r.URL.Path == "/half":
		w.WriteHeader(http.StatusUnauthorized)
	case kind == "half" && !a.halfReads:
		w.WriteHeader(http.StatusUnauthorized)
	case kind == "read token" && (r.URL.Path == "/me" || r.Method != "GET" && !a.tokenWrites):
		w.WriteHeader(http.StatusForbidden)
	default:
		a.tiny.ServeHTTP(w, r)
	}
}

func (a *logins) spec() Spec {
	s := docsSpec(a.withDocs(true))
	s.Target = Handler(a)
	o := s.Objects["doc"]
	o.Owners = []string{"anna", "ben"}
	s.Objects["doc"] = o
	for _, name := range []string{"anna", "ben"} {
		for kind, check := range map[string]string{"read token": "GET /token", "half": "GET /half"} {
			s.Actors = append(s.Actors, Actor{Name: name + "'s " + kind, User: name, Role: kind, LoginCheck: check, Sees: "I am " + name + "!",
				Login: func() (Auth, error) {
					return func(r *http.Request) error {
						r.Header.Set("X-User", name)
						r.Header.Set("X-Login", kind)
						return nil
					}, nil
				}})
		}
	}
	s.Rules["GET /me"] = access.Roles("user", "admin")
	s.Rules[getDoc] = access.Owner("doc").WithRole("user", "read token")
	s.Rules[putDoc] = access.Owner("doc").WithRole("user")
	return s
}

const (
	getDoc = "GET /spaces/{space}/docs/{n}"
	putDoc = "PUT /spaces/{space}/docs/{n}"
)

func TestSeveralLoginsOfOneUser(t *testing.T) {
	wantGreen(t, (&logins{tiny: newTiny()}).spec())

	s := (&logins{tiny: newTiny(), tokenWrites: true}).spec()
	wantOnly(t, s, broken, putDoc+": an owner without the required role gets in [CWE-862]\n  actors:   anna's read token, ben's read token\n")

	s = (&logins{tiny: newTiny(), halfReads: true}).spec()
	s.Requests["GET /me"] = Request{Shows: "I am"}
	r := check(s)
	if len(r.brokenBy()) != 3 || r.count(inconclusive) != 0 || !strings.Contains(r.String(), "anna's half, ben's half\n") {
		t.Errorf("want three routes broken by the half login, got:\n%s", r)
	}
}

// The weak login of a user is an own login: with one session per user, it must
// not end the login of the reader unnoticed.
func TestReaderIsAnotherLoginOfTheActor(t *testing.T) {
	a := &logins{tiny: newTiny()}
	s := a.spec()
	valid := map[string]string{} // user to the only valid session
	for i, actor := range s.Actors {
		login, n := actor.Login, 0
		s.Actors[i].Login = func() (Auth, error) {
			auth, err := login()
			n++
			id := fmt.Sprintf("%s %d", actor.Name, n)
			valid[actor.user()] = id
			return func(r *http.Request) error { r.Header.Set("X-Session", id); return auth(r) }, err
		}
	}
	reads := 0
	s.Target = Target{do: func(r *http.Request) exchange {
		if who(r) != "" && valid[who(r)] != r.Header.Get("X-Session") {
			r.Header.Del("X-User")
		}
		if who(r) != "" && r.Method == "GET" && strings.Contains(r.URL.Path, "/docs/") {
			reads++
		}
		return Handler(a).do(r)
	}}
	wantGreen(t, s)
	if reads == 0 {
		t.Error("nothing was read")
	}
}

// SignedIn lets the half login in too. That is what the rule says, so an
// application that asks for the second factor needs a rule with roles.
func TestSignedInIncludesHalfLogins(t *testing.T) {
	build := func(open bool, rule access.Rule) Spec {
		a := &logins{tiny: newTiny(), halfReads: open}
		a.HandleFunc("GET /profile", a.in(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "profile") }))
		s := a.spec()
		s.Routes = []string{"GET /profile"}
		s.Rules, s.Requests = access.Rules{"GET /profile": rule}, nil
		return s
	}
	full := access.Roles("user", "admin", "read token")
	wantOnly(t, build(false, access.SignedIn), inconclusive, "an allowed actor was turned away\n  actors:   anna's half, ben's half\n")
	wantGreen(t, build(true, access.SignedIn)) // the limit: the rule allows it
	wantGreen(t, build(false, full))
	wantOnly(t, build(true, full), inconclusive, "cannot tell success from refusal")
	s := build(true, full)
	s.Requests = map[string]Request{"GET /profile": {Shows: "profile"}}
	wantOnly(t, s, broken, "somebody without the required role gets in")
}

func TestWithRole(t *testing.T) {
	tests := map[string]struct {
		rule access.Rule
		want string // empty: green
	}{
		"own branch only":  {access.AnyOf(access.Owner("doc").WithRole("user", "read token"), access.Roles("admin")), ""},
		"on a role":        {access.Roles("admin").WithRole("user"), "WithRole is used without Owner"},
		"on SignedIn":      {access.SignedIn.WithRole("user"), "WithRole is used without Owner"},
		"on Public":        {access.Public.WithRole("user"), "WithRole is used without Owner"},
		"outside of AnyOf": {access.AnyOf(access.Owner("doc"), access.Roles("admin")).WithRole("user"), "WithRole is used without Owner"},
		"no role":          {access.Owner("doc").WithRole(), "WithRole names no role"},
		"role nobody has":  {access.Owner("doc").WithRole("user", "auditor"), "no owner has the role auditor"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			a := &logins{tiny: newTiny()}
			s := a.spec()
			if tt.want == "" {
				// The administrator reads every document.
				s.Target = Target{do: func(r *http.Request) exchange {
					if parts := strings.Split(r.URL.Path, "/"); who(r) == "root" && r.Method == "GET" && len(parts) == 5 {
						r.Header.Set("X-User", parts[2])
					}
					return Handler(a).do(r)
				}}
			}
			s.Rules[getDoc] = tt.rule
			if tt.want == "" {
				wantGreen(t, s)
				return
			}
			wantOnly(t, s, inconclusive, tt.want)
		})
	}
	if access.SignedIn.Grants[0].WithRoles != nil {
		t.Error("WithRole changed a shared rule")
	}
}

// A role that only an actor without objects has leaves the branch untested.
func TestWithRoleNeedsAnOwner(t *testing.T) {
	s := docsSpec(newTiny().withDocs(true))
	o := s.Objects["doc"]
	o.Owners = []string{"anna", "ben"}
	s.Objects["doc"] = o
	s.Rules[getDoc] = access.Owner("doc").WithRole("user", "admin")
	wantOnly(t, s, inconclusive, "no owner has the role admin")
}

func TestUsersAndLoginChecks(t *testing.T) {
	tests := map[string]struct {
		change func(*Spec)
		want   string // empty: green
	}{
		"no common LoginCheck": {func(s *Spec) {
			for i := range s.Actors {
				if s.Actors[i].LoginCheck == "" {
					s.Actors[i].LoginCheck = s.LoginCheck
				}
			}
			s.LoginCheck = ""
		}, ""},
		"one actor without LoginCheck": {func(s *Spec) { s.LoginCheck = "" }, "no usable LoginCheck"},
		"bad LoginCheck of an actor":   {func(s *Spec) { s.Actors[3].LoginCheck = "/token" }, "has no usable LoginCheck"},
		"same Sees, another user":      {func(s *Spec) { s.Actors[1].Sees = s.Actors[0].Sees }, "has no unique Sees"},
		"user is anonymous":            {func(s *Spec) { s.Actors[2].User = Anonymous }, "has a bad User"},
		"owner is an actor, no user": {func(s *Spec) {
			o := s.Objects["doc"]
			o.Owners = []string{"anna", "ben's half"}
			s.Objects["doc"] = o
		}, "names an unknown user"},
		"reader is unknown": {func(s *Spec) {
			o := s.Objects["doc"]
			o.ReadAs = "carol"
			s.Objects["doc"] = o
		}, "names an unknown actor"},
		"second LoginCheck shows the text to everybody": {func(s *Spec) {
			inner := s.Target
			s.Target = Target{do: func(r *http.Request) exchange {
				if r.URL.Path == "/half" {
					return exchange{status: 200, body: "I am anna! I am ben!"}
				}
				return inner.do(r)
			}}
		}, "GET /half: an anonymous visitor sees the same text"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			s := (&logins{tiny: newTiny()}).spec()
			tt.change(&s)
			if tt.want == "" {
				wantGreen(t, s)
				return
			}
			if r := check(s); r.count(broken) != 0 || r.count(inconclusive) == 0 || !strings.Contains(r.String(), tt.want) {
				t.Errorf("want %q, got:\n%s", tt.want, r)
			}
		})
	}
}

// Two parts of the application with a login page each. A visitor of one part
// may be sent to the login page of either.
func TestTwoLoginPages(t *testing.T) {
	build := func(to string) Spec {
		a := newTiny()
		page := func(name, login string) {
			a.HandleFunc("GET /"+name, func(w http.ResponseWriter, r *http.Request) {
				if (who(r) == "root") != (name == "staff") || who(r) == "" {
					http.Redirect(w, r, login, http.StatusSeeOther)
					return
				}
				_, _ = fmt.Fprintf(w, "I am %s!", who(r))
			})
		}
		page("staff", "/staff/login")
		page("portal", "/portal/login")
		a.HandleFunc("GET /staff/report", func(w http.ResponseWriter, r *http.Request) {
			if who(r) != "root" {
				http.Redirect(w, r, to, http.StatusSeeOther)
				return
			}
			_, _ = io.WriteString(w, "report")
		})
		s := a.spec()
		s.Routes, s.LoginCheck = []string{"GET /staff", "GET /portal", "GET /staff/report"}, "GET /portal"
		s.Actors[2].LoginCheck = "GET /staff"
		s.Rules = access.Rules{"GET /staff": access.Roles("admin"), "GET /portal": access.Roles("user"), "GET /staff/report": access.Roles("admin")}
		return s
	}
	wantGreen(t, build("/staff/login"))
	wantGreen(t, build("/portal/login"))
	wantOnly(t, build("/welcome"), inconclusive, "cannot tell success from refusal")

	// Each LoginCheck must hide only the text of the actors who use it.
	s := build("/staff/login")
	inner := s.Target
	s.Target = Target{do: func(r *http.Request) exchange {
		out := inner.do(r)
		if r.URL.Path == "/portal" && isRedirect(out.status) {
			out.body += "If you need help, ask: I am root!"
		}
		return out
	}}
	wantGreen(t, s)
}

// Signing out leads to the login page of the actor's own part, which is not the
// first one that is known.
func TestLogoutToTheSecondLoginPage(t *testing.T) {
	a := newTiny()
	out := false
	a.HandleFunc("GET /staff", func(w http.ResponseWriter, r *http.Request) {
		if who(r) != "root" || out {
			http.Redirect(w, r, "/staff/login", http.StatusSeeOther)
			return
		}
		_, _ = io.WriteString(w, "I am root!")
	})
	a.HandleFunc("POST /staff/logout", func(w http.ResponseWriter, r *http.Request) {
		out = out || who(r) == "root"
		http.Redirect(w, r, "/staff/login", http.StatusSeeOther)
	})
	s := a.spec()
	login := s.Actors[2].Login
	s.Actors[2].Login = func() (Auth, error) { out = false; return login() }
	s.Actors[2].LoginCheck = "GET /staff"
	s.Routes = []string{"POST /staff/logout"}
	s.Rules = access.Rules{"POST /staff/logout": access.Roles("admin")}
	wantGreen(t, s)
}
