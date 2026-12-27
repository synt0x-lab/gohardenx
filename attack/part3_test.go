package attack

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/gohardenx/access"
)

var quiet = log.New(io.Discard, "", 0)

// Errors: only the text that was meant for the report shows.

// badLogin is like the error of a database driver.
type badLogin struct{ password string }

func (e *badLogin) Error() string { return "no access with " + e.password }

func TestPrintableErrors(t *testing.T) {
	secret := errors.New("secret-dsn")
	for name, tt := range map[string]struct {
		err  error
		show string
	}{
		"plain":       {secret, "of type *errors.errorString; its text is withheld"},
		"cause":       {Printable("no table for\nsessions", secret), "error: no table for sessions\n"},
		"%w outside":  {fmt.Errorf("secret-outer: %w", Printable("no table", secret)), "error: no table\n"},
		"%w inside":   {Printable("no table", fmt.Errorf("secret-inner: %w", secret)), "error: no table\n"},
		"joined":      {errors.Join(secret, Printable("no table", nil)), "error: no table\n"},
		"two":         {Printable("no table", Printable("secret-second", secret)), "error: no table\n"},
		"%w, no mark": {fmt.Errorf("secret-outer: %w", secret), "of type *fmt.wrapError, *errors.errorString; its text is withheld"},
		"own type":    {fmt.Errorf("secret-outer: %w", fmt.Errorf("a: %w, b: %w", &badLogin{"secret-password"}, secret)), "of type *fmt.wrapError, *fmt.wrapErrors, *attack.badLogin, *errors.errorString; its text"},
		"many": {errors.Join(secret, secret, secret, secret, secret, secret, secret, secret, secret, secret),
			"of type *errors.joinError" + strings.Repeat(", *errors.errorString", 7) + "; its text"},
	} {
		for _, where := range []string{"Login", "New", "Auth"} {
			a := newTiny()
			s := a.spec()
			switch where {
			case "Login":
				s.Actors[0].Login = func() (Auth, error) { return nil, tt.err }
			case "Auth":
				s.Actors[0].Login = func() (Auth, error) { return func(*http.Request) error { return tt.err }, nil }
			case "New":
				a.HandleFunc("GET /docs/{n}", a.in(func(http.ResponseWriter, *http.Request) {}))
				s.Routes = a.Routes()
				s.Rules["GET /docs/{n}"] = access.Owner("doc")
				o := s.Objects["doc"]
				o.New = func(string, string) (Params, error) { return nil, tt.err }
				s.Objects["doc"] = o
			}
			text := check(s).String()
			if !strings.Contains(text, where) || !strings.Contains(text, tt.show) || strings.Contains(text, "secret-") {
				t.Errorf("%s in %s: want %q and nothing else, got:\n%s", name, where, tt.show, text)
			}
		}
	}
	if err := Printable("text", secret); err.Error() != "text" || !errors.Is(err, secret) {
		t.Error("the cause is shown, or cannot be found")
	}
}

// Logins: one may be used again, but never after a write or on another route.

func TestLoginsAreReused(t *testing.T) {
	a := newTiny()
	live, last := map[string]bool{}, 0
	s := a.spec()
	logins, wrote := 0, false
	for i := range s.Actors {
		name := s.Actors[i].Name
		s.Actors[i].Login = func() (Auth, error) {
			logins++
			last++
			id := fmt.Sprintf("%s-%d", name, last)
			live[id] = true
			return func(r *http.Request) error { r.Header.Set("X-User", name); r.Header.Set("X-Session", id); return nil }, nil
		}
	}
	stale := map[string]bool{} // logins from before the last write
	routeOf := map[string]string{}
	inner := s.Target.do
	s.Target = Target{do: func(r *http.Request) exchange {
		id := r.Header.Get("X-Session")
		if id != "" && !live[id] {
			return exchange{status: http.StatusUnauthorized}
		}
		if r.Method != "GET" {
			if stale[id] {
				t.Error("a login from before a write attacks")
			}
			wrote = true
			for other := range live {
				stale[other] = true
			}
		} else if id != "" && r.URL.Path != "/me" {
			if at := routeOf[id]; at != "" && at != r.URL.Path {
				t.Errorf("a login went from %s to %s", at, r.URL.Path)
			}
			routeOf[id] = r.URL.Path
			if stale[id] {
				t.Error("a login from before a write is used on a page")
			}
		}
		if r.URL.Path == "/bye" {
			delete(live, id)
		}
		return inner(r)
	}}
	for _, p := range []string{"GET /a", "GET /b", "GET /bye", "POST /c", "POST /d"} {
		a.HandleFunc(p, a.in(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "fine") }))
		s.Rules[p] = access.SignedIn
	}
	// Here the same actor writes many times, to a foreign document and a missing one.
	a.HandleFunc("PUT /docs/{n}", a.in(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := a.docs[who(r)+"/"+r.PathValue("n")]; !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, "saved")
	}))
	o := s.Objects["doc"]
	o.Read, o.Missing = "", Params{"n": "999999"}
	s.Objects["doc"] = o
	s.Rules["PUT /docs/{n}"] = access.Owner("doc")
	s.Requests["PUT /docs/{n}"] = Request{Shows: "saved"}
	s.Routes = a.Routes()
	if wantGreen(t, s); !wrote || logins == 0 {
		t.Error("nothing was tried")
	}
}

func TestReuseSavesLogins(t *testing.T) {
	a := newTiny()
	a.HandleFunc("GET /docs/{n}", a.in(func(w http.ResponseWriter, r *http.Request) {
		text, ok := a.docs[who(r)+"/"+r.PathValue("n")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, text)
	}))
	s := a.spec()
	o := s.Objects["doc"]
	o.Read, o.Missing = "GET /docs/{n}", Params{"n": "999999"}
	s.Objects["doc"] = o
	s.Routes = []string{"GET /docs/{n}"}
	s.Rules = access.Rules{"GET /docs/{n}": access.Owner("doc")}
	logins := 0
	for i := range s.Actors {
		login := s.Actors[i].Login
		s.Actors[i].Login = func() (Auth, error) { logins++; return login() }
	}
	if wantGreen(t, s); logins != 13 { // three attack, two read back, two follow a link, three look for Missing, and three for session cookies
		t.Errorf("%d logins for three actors on one page", logins)
	}
}

// Tokens.

// forms has a token per login, and a new one for each page if once is set.
type forms struct {
	*tiny
	tokens    map[string]string // token to login
	n         int
	owner     bool // is the owner checked?
	anonymous bool // does a visitor without a login get a token?
	header    bool
	used      map[string]string // login to the token that came with an attack
}

func newForms() *forms {
	f := &forms{tiny: newTiny(), tokens: map[string]string{}, owner: true, anonymous: true, used: map[string]string{}}
	page := func(w http.ResponseWriter, r *http.Request) {
		f.n++
		token := fmt.Sprintf(`t+%d"&`, f.n)
		f.tokens[token] = who(r)
		http.SetCookie(w, &http.Cookie{Name: "form", Value: fmt.Sprint(f.n)})
		_, _ = fmt.Fprintf(w, `<form><input type=hidden name="csrf" value="%s"></form>`, strings.NewReplacer("+", "&#43;", `"`, "&#34;", "&", "&amp;").Replace(token))
	}
	f.HandleFunc("GET /form", f.in(page))
	f.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) {
		if f.anonymous {
			page(w, r)
		}
	})
	f.HandleFunc("GET /docs/{n}", f.in(func(w http.ResponseWriter, r *http.Request) {
		text, ok := f.docs[who(r)+"/"+r.PathValue("n")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, text)
	}))
	f.HandleFunc("GET /docs/{n}/edit", f.in(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := f.docs[who(r)+"/"+r.PathValue("n")]; !ok {
			http.NotFound(w, r)
			return
		}
		page(w, r)
	}))
	f.HandleFunc("POST /docs/{n}", func(w http.ResponseWriter, r *http.Request) {
		token := r.PostFormValue("csrf")
		if f.header {
			token = r.Header.Get("X-Csrf")
		}
		c, err := r.Cookie("form")
		if login, ok := f.tokens[token]; !ok || login != who(r) || err != nil || !strings.HasPrefix(token, "t+"+c.Value+`"`) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		delete(f.tokens, token)
		f.used[who(r)] = token
		if who(r) == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		for key := range f.docs {
			if owner, n, _ := strings.Cut(key, "/"); n == r.PathValue("n") && (owner == who(r) || !f.owner) {
				f.docs[key] = r.PostFormValue("text")
				return
			}
		}
		http.NotFound(w, r)
	})
	return f
}

const saveDoc = "POST /docs/{n}"

func (f *forms) spec(token Token) Spec {
	s := f.tiny.spec()
	s.Actors = s.Actors[:2]
	o := s.Objects["doc"]
	o.Read, o.Missing = "GET /docs/{n}", Params{"n": "999999"}
	s.Objects["doc"] = o
	s.Routes = []string{"GET /me", saveDoc}
	s.Rules = access.Rules{"GET /me": access.SignedIn, saveDoc: access.Owner("doc")}
	s.Requests[saveDoc] = Request{Body: Form(url.Values{"text": {Marker}}), Token: token}
	return s
}

func TestFormToken(t *testing.T) {
	login := map[string]string{Anonymous: "GET /login"}
	for name, token := range map[string]Token{
		"page":        {From: "GET /form", Field: "csrf", FromFor: login},
		"own object":  {From: "GET /docs/{n}/edit", Field: "csrf", FromFor: login},
		"header":      {From: "GET /form", Field: "csrf", Header: "X-Csrf", FromFor: login},
		"one by name": {From: "GET /login", Field: "csrf", FromFor: map[string]string{"anna": "GET /form"}},
	} {
		f := newForms()
		f.header = token.Header != ""
		s := f.spec(token)
		wantGreen(t, s)
		if len(f.used) != 3 {
			t.Errorf("%s: only %d of three got past the defence against CSRF", name, len(f.used))
		}
		// The missing check must show, although every form has a token.
		f = newForms()
		f.header, f.owner = token.Header != "", false
		r := check(f.spec(token))
		if !slices.Equal(r.brokenBy(), []string{saveDoc}) || r.count(inconclusive) > 0 {
			t.Errorf("%s: want the hole, got:\n%s", name, r)
		}
		if strings.Contains(r.String(), "t+") {
			t.Error("the report shows a token")
		}
	}
}

func TestTokenMissing(t *testing.T) {
	// Nobody opens a form without a login, and nothing says so.
	wantProblem(t, newForms().spec(Token{From: "GET /form", Field: "csrf"}), "no CSRF token for anonymous")
	wantProblem(t, newForms().spec(Token{From: "GET /docs/{n}/edit", Field: "csrf"}), "this actor cannot own one")
	wantProblem(t, newForms().spec(Token{From: "GET /form", Field: "other"}), "no CSRF token for anna")

	f := newForms()
	f.anonymous = false
	s := f.spec(Token{From: "GET /form", Field: "csrf", FromFor: map[string]string{Anonymous: ""}})
	r := check(s)
	if !r.green() || !slices.Equal(r.noToken, []string{saveDoc + " as anonymous"}) || !strings.Contains(r.String(), "\nAttacked without a CSRF token") {
		t.Errorf("want green with a list, got:\n%s", r)
	}

	for _, token := range []Token{
		{From: "GET /form"}, {Field: "csrf"}, {From: "POST /form", Field: "csrf"}, {From: "/form", Field: "csrf"},
		{From: "GET /form", Field: "csrf", Header: "Cookie"}, {From: "GET /form", Field: "csrf", Header: "a b"},
		{From: "GET /form", Field: "csrf", FromFor: map[string]string{"nobody": ""}},
		{From: "GET /form", Field: "csrf", FromFor: map[string]string{"anna": "form"}},
	} {
		r := check(newForms().spec(token))
		if r.green() || r.count(broken) > 0 {
			t.Errorf("%+v: want inconclusive, got:\n%s", token, r)
		}
	}
	s = newForms().spec(Token{From: "GET /form", Field: "csrf"})
	s.Requests[saveDoc] = Request{Body: JSON("x"), Token: s.Requests[saveDoc].Token}
	wantProblem(t, s, "the token needs a Header")
}

func TestFindToken(t *testing.T) {
	for page, want := range map[string]string{
		`<input name="csrf" value="a">`:                                                    "a",
		`<INPUT type=hidden VALUE='a&amp;b&#43;' Name=csrf />`:                             "a&b+",
		`<input value=a name=csrf>`:                                                        "a",
		`<input name="csrf" value="a"><input name="csrf" value="b">`:                       "a",
		`<input name="csrf"><input name="csrf" value="b">`:                                 "b",
		`<!-- <input name="csrf" value="old"> --><input name="csrf" value="new">`:          "new",
		`<!-- > <input name="csrf" value="old"> --><input name="csrf" value="new">`:        "new",
		`<script>"<input name='csrf' value='x'>"</script><input name=csrf value=y>`:        "y",
		`<TextArea><input name=csrf value=x></TEXTAREA><input name=csrf value=y>`:          "y",
		`<title>İ<input name=csrf value=x></title><input name=csrf value=y>`:               "y",
		`<input data-x="<input name=csrf value=x>" name="other"><input name=csrf value=y>`: "y",
		`<meta name="csrf" content="m">`:                                                   "m",
		`<input name="csrf2" value="a"> name="csrf" value="b"`:                             "",
		`<inputs name="csrf" value="a">`:                                                   "",
		`<input name="x" name="csrf" value="a">`:                                           "",
		`a < b <input name=csrf value=c>`:                                                  "c",
		`<input name="csrf" value="a`:                                                      "",
		`<!-- <input name="csrf" value="a">`:                                               "",
		`<script><input name="csrf" value="a">`:                                            "",
		``:                                                                                 "",
	} {
		if got := findToken(page, "csrf"); got != want {
			t.Errorf("%q: got %q, want %q", page, got, want)
		}
	}
}

func FuzzFindToken(f *testing.F) {
	f.Add(`<!-- x --><script></script><input a = 'b' name="csrf" value=x/>`)
	f.Add(`<input name=<>=">`)
	f.Fuzz(func(_ *testing.T, page string) { findToken(page, "csrf") })
}

func TestPageCookies(t *testing.T) {
	r, _ := http.NewRequest("GET", "http://localhost/", nil)
	r.Header.Add("Cookie", "session=s; form=old")
	r.Header.Add("Cookie", "gone=1; odd=a b")
	addPageCookies(r, []*http.Cookie{{Name: "form", Value: "new"}, {Name: "gone", MaxAge: -1}, {Name: "late", Value: "x", Expires: time.Unix(1, 0)}})
	if got := strings.Join(r.Header.Values("Cookie"), "; "); got != "session=s; odd=a b; form=new" {
		t.Errorf("got %q", got)
	}
}

// Exceptions.

const openPage, openID = "GET /open", visitorGetsIn

// withHole has a page that everybody may open, against its rule.
func withHole() Spec {
	a := newTiny()
	a.HandleFunc(openPage, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "secret plan") })
	s := a.spec()
	s.Routes = a.Routes()
	s.Rules[openPage] = access.SignedIn
	s.Requests[openPage] = Request{Shows: "secret plan"}
	return s
}

func accepted() Exception {
	return Exception{Route: openPage, Finding: openID, Actors: []string{Anonymous}, Reason: "ticket 412:\nold client", Until: "2027-01-31"}
}

func onDay(t *testing.T, day string) {
	t.Helper()
	at, err := time.Parse(time.DateTime, day)
	if err != nil {
		t.Fatal(err)
	}
	old := today
	today = func() time.Time { return at }
	t.Cleanup(func() { today = old })
}

func TestException(t *testing.T) {
	onDay(t, "2027-01-31 23:59:59")
	s := withHole()
	if check(s).green() {
		t.Fatal("the hole is not found")
	}
	{
		s.Exceptions = []Exception{accepted()}
		r := check(s)
		if !r.green() || len(r.brokenBy()) != 0 {
			t.Errorf("want green, got:\n%s", r)
		}
		for _, want := range []string{"gohardenx: 0 broken, 0 inconclusive, ", ", 1 accepted by an exception\n", "\nACCEPTED for now\nBROKEN  GHX-ACCESS-01  GET /open: a visitor",
			"  until:    2027-01-31\n", "  because:  ticket 412: old client\n"} {
			if !strings.Contains(r.String(), want) {
				t.Errorf("missing %q in:\n%s", want, r)
			}
		}
	}

	onDay(t, "2027-02-01 00:00:00")
	r := check(s)
	if r.green() || r.count(broken) != 1 || r.count(inconclusive) != 0 || !strings.Contains(r.String(), "  expired:  2027-01-31\n") || strings.Contains(r.String(), "ACCEPTED") {
		t.Errorf("want red after the last day, got:\n%s", r)
	}
}

func TestExceptionFitsOneFinding(t *testing.T) {
	onDay(t, "2027-01-01 12:00:00")
	for name, change := range map[string]func(*Exception){
		"route":    func(e *Exception) { e.Route = "GET /me" },
		"ID":       func(e *Exception) { e.Finding = roleMissing },
		"more":     func(e *Exception) { e.Actors = append(e.Actors, "ben") },
		"none":     func(e *Exception) { e.Actors = nil },
		"evidence": func(e *Exception) { e.Evidence = "something else" },
	} {
		s := withHole()
		e := accepted()
		change(&e)
		s.Exceptions = []Exception{e}
		r := check(s)
		if r.count(broken) != 1 || r.count(inconclusive) != 1 || !strings.Contains(r.String(), "an exception is not needed") {
			t.Errorf("%s: want both red, got:\n%s", name, r)
		}
	}
	// The hole is closed, and the exception is left over. The same one twice is
	// one too many.
	s := withHole()
	s.Rules[openPage] = access.Public
	s.Exceptions = []Exception{accepted()}
	wantProblem(t, s, "GET /open: an exception is not needed")
	s = withHole()
	s.Exceptions = []Exception{accepted(), accepted()}
	wantProblem(t, s, "an exception is not needed")

	for _, change := range []func(*Exception){
		func(e *Exception) { e.Route = "" }, func(e *Exception) { e.Finding = " " }, func(e *Exception) { e.Reason = "\n" },
		func(e *Exception) { e.Until = "" }, func(e *Exception) { e.Until = "31.1.2027" }, func(e *Exception) { e.Until = "2027-02-30" },
	} {
		s := withHole()
		e := accepted()
		change(&e)
		s.Exceptions = []Exception{e}
		wantProblem(t, s, "bad exception number 1")
	}
}

// Two findings with one title: the evidence says which.
func TestExceptionNeedsEvidence(t *testing.T) {
	onDay(t, "2027-01-01 12:00:00")
	run := func(e Exception) *report {
		r := &report{held: 1}
		for _, evidence := range []string{"first", "second"} {
			f := proven(openID, openPage)
			f.evidence = evidence
			r.add(f, Anonymous, "", 200)
		}
		r.accept([]Exception{e})
		return r
	}
	if r := run(accepted()); r.count(broken) != 2 || !strings.Contains(r.String(), "fits more than one finding") {
		t.Errorf("want both, got:\n%s", r)
	}
	e := accepted()
	e.Evidence = "second"
	if r := run(e); r.count(broken) != 1 || r.findings[0].evidence != "first" || len(r.accepted) != 1 {
		t.Errorf("want one, got:\n%s", r)
	}
}

// What an exception accepts says nothing about a defence that was removed.
func TestExceptionAndProve(t *testing.T) {
	onDay(t, "2027-01-01 12:00:00")
	s := withHole()
	s.Exceptions = []Exception{accepted()}
	if by := check(s).brokenBy(); len(by) != 0 {
		t.Errorf("counted: %v", by)
	}
	// Fewer actors than before are nothing new either; one more is.
	e := accepted()
	e.Actors = []string{Anonymous, "ben"}
	s.Exceptions = []Exception{e}
	if by := check(s).brokenBy(); len(by) != 0 {
		t.Errorf("counted: %v", by)
	}
	e.Actors = []string{"ben"}
	s.Exceptions = []Exception{e}
	if by := check(s).brokenBy(); !slices.Equal(by, []string{openPage}) {
		t.Errorf("not counted: %v", by)
	}
}

// Pages that do not give an actor a token of their own.

// adminForm has a form for administrators. Everybody else gets what others does.
func adminForm(others http.HandlerFunc) (*tiny, Spec) {
	a := newTiny()
	a.HandleFunc("GET /admin/new", func(w http.ResponseWriter, r *http.Request) {
		if who(r) != "root" {
			others(w, r)
			return
		}
		_, _ = io.WriteString(w, `<h1>New</h1><input name=csrf value=of-root>`)
	})
	a.HandleFunc("POST /admin/things", func(w http.ResponseWriter, r *http.Request) {
		if r.PostFormValue("csrf") != "of-"+who(r) {
			http.Error(w, "bad token", http.StatusForbidden)
			return
		}
		_, _ = io.WriteString(w, "created") // the hole: no check of the role
	})
	s := a.spec()
	s.Routes = []string{"GET /me", "POST /admin/things"}
	s.Rules["POST /admin/things"] = access.Roles("admin")
	s.Requests["POST /admin/things"] = Request{Shows: "created",
		Token: Token{From: "GET /admin/new", Field: "csrf", FromFor: map[string]string{Anonymous: ""}}}
	return a, s
}

func TestTokenOfAVisitor(t *testing.T) {
	const strange = "the CSRF token of anna may belong to a visitor"
	n := 0
	for name, tt := range map[string]struct {
		others http.HandlerFunc
		want   string
	}{
		"constant": {func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "<h1>Sign in</h1><input name=csrf value=x>")
		}, strange},
		"random": {func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprintf(w, "<h1>Sign in</h1><input name=csrf value=%s>", newMarker())
		}, strange},
		// In the first two rounds, this changes for the visitor only.
		"slow clock": {func(w http.ResponseWriter, _ *http.Request) {
			n++
			_, _ = fmt.Fprintf(w, "<h1>Sign in</h1><i>%d</i><input name=csrf value=x>", n/4)
		}, strange},
		"error page": {func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprintf(w, "<input name=csrf value=x-%s>", who(r))
		}, "no CSRF token for anna"},
		"new user": {func(w http.ResponseWriter, _ *http.Request) {
			http.SetCookie(w, &http.Cookie{Name: "as", Value: "nobody"})
			_, _ = io.WriteString(w, "<input name=csrf value=of->")
		}, "LoginCheck no longer shows"},
	} {
		a, s := adminForm(tt.others)
		// A cookie of the page can replace the login.
		s.Target = Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, err := r.Cookie("as"); err == nil {
				r.Header.Del("X-User")
			}
			a.ServeHTTP(w, r)
		}))
		r := check(s)
		if r.green() || r.count(broken) > 0 || !strings.Contains(r.String(), tt.want) {
			t.Errorf("%s: want inconclusive with %q, got:\n%s", name, tt.want, r)
		}
	}
	// With a token of their own, the hole shows, although the page is no form.
	_, s := adminForm(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "<input name=csrf value=of-%s>", who(r))
	})
	if r := check(s); !slices.Equal(r.brokenBy(), []string{"POST /admin/things"}) || r.count(inconclusive) > 0 {
		t.Errorf("want the hole, got:\n%s", r)
	}
}

// Random tokens of an actor and of a visitor may begin with another character each, and keep it
// over two rounds. That is chance, and not a token that belongs to the login.
func TestTokensBeginAlikeByChance(t *testing.T) {
	seen := map[string]int{}
	_, s := adminForm(func(w http.ResponseWriter, r *http.Request) {
		n, first := seen[who(r)], "abcd"
		if who(r) == "" {
			first = "efgh"
		}
		seen[who(r)]++
		_, _ = fmt.Fprintf(w, "<h1>Sign in</h1><input name=csrf value=%c%dx>", first[n/2%len(first)], n)
	})
	r := check(s)
	for _, name := range []string{"anna", "ben"} {
		if !strings.Contains(r.String(), "the CSRF token of "+name+" may belong to a visitor") {
			t.Errorf("%s is missing in:\n%s", name, r)
		}
		if seen[name] < 4 {
			t.Errorf("%s: only %d rounds", name, seen[name])
		}
	}
}

// The page ends the login on the server and sets no cookie. LoginCheck
// then answers with an error, a page for everybody, or a redirect.
func TestTokenPageEndsLogin(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusOK, http.StatusSeeOther} {
		t.Run(fmt.Sprint(status), func(t *testing.T) { tokenPageEndsLogin(t, status) })
	}
}

func tokenPageEndsLogin(t *testing.T, status int) {
	ended := map[string]bool{}
	a, s := adminForm(func(w http.ResponseWriter, r *http.Request) {
		ended[r.Header.Get("X-Session")] = true
		_, _ = fmt.Fprintf(w, "<p>%s</p><input name=csrf value=x>", who(r))
	})
	n := 0
	for i := range s.Actors {
		login := s.Actors[i].Login
		s.Actors[i].Login = func() (Auth, error) {
			n++
			id := fmt.Sprint(n)
			auth, err := login()
			return func(r *http.Request) error { r.Header.Set("X-Session", id); return auth(r) }, err
		}
	}
	s.Target = Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if id := r.Header.Get("X-Session"); id != "" && ended[id] {
			r.Header.Del("X-User")
		}
		if r.URL.Path == "/me" && who(r) == "" {
			w.Header().Set("Location", "/login")
			w.WriteHeader(status)
			_, _ = io.WriteString(w, "Welcome, please sign in")
			return
		}
		a.ServeHTTP(w, r)
	}))
	wantProblem(t, s, "LoginCheck no longer shows")
}

// The page sets its cookie only if the browser has none yet.
func TestTokenCookieSetOnce(t *testing.T) {
	a := newTiny()
	a.HandleFunc("GET /form", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("form")
		if err != nil {
			c = &http.Cookie{Name: "form", Value: newMarker()}
			http.SetCookie(w, c)
		}
		_, _ = fmt.Fprintf(w, "<input name=csrf value=%s>", c.Value)
	})
	a.HandleFunc("POST /save", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("form"); err != nil || c.Value != r.PostFormValue("csrf") || who(r) == "" {
			w.WriteHeader(http.StatusForbidden)
		}
	})
	s := a.spec()
	s.Routes = []string{"GET /me", "POST /save"}
	s.Rules["POST /save"] = access.SignedIn
	s.Requests["POST /save"] = Request{Token: Token{From: "GET /form", Field: "csrf"}}
	wantGreen(t, s)
}

// Every page, also LoginCheck, replaces the token of the login.
func TestTokenReplacedByLoginCheck(t *testing.T) {
	f := newForms()
	s := f.spec(Token{From: "GET /form", Field: "csrf", FromFor: map[string]string{Anonymous: "GET /login"}})
	inner := s.Target.do
	s.Target = Target{do: func(r *http.Request) exchange {
		if r.Method == "GET" {
			for token, login := range f.tokens {
				if login == who(r) {
					delete(f.tokens, token)
				}
			}
		}
		return inner(r)
	}}
	wantGreen(t, s)
}

// Logins, once more.

// signed gives every login a number, in the header X-Session.
func signed(s Spec) (count *int) {
	count = new(int)
	for i := range s.Actors {
		login := s.Actors[i].Login
		s.Actors[i].Login = func() (Auth, error) {
			*count++
			id := fmt.Sprint(*count)
			auth, err := login()
			return func(r *http.Request) error { r.Header.Set("X-Session", id); return auth(r) }, err
		}
	}
	return count
}

// A link that deletes is a write too: the login that deleted an own document does
// not attack one of another user.
func TestNoReuseAfterGetThatWrites(t *testing.T) {
	const link = "GET /docs/{n}/delete"
	f := newForms()
	used := map[string]string{} // login to the owner of what it deleted
	f.HandleFunc(link, f.in(func(_ http.ResponseWriter, r *http.Request) {
		for key := range f.docs {
			if owner, n, _ := strings.Cut(key, "/"); n == r.PathValue("n") {
				id := r.Header.Get("X-Session")
				if used[id] != "" && used[id] != owner {
					t.Errorf("login %s was used again after it deleted something", id)
				}
				used[id] = owner
				delete(f.docs, key)
			}
		}
	}))
	s := f.spec(Token{})
	s.Routes, s.Rules, s.Requests = []string{link}, access.Rules{link: access.Owner("doc")}, nil
	signed(s)
	r := check(s)
	if !slices.Equal(r.brokenBy(), []string{link}) || len(used) == 0 {
		t.Errorf("want the hole, got:\n%s", r)
	}
}

// Attacked and idle rounds must not differ in how often somebody signs in.
func TestControlRoundsSignInAnew(t *testing.T) {
	const save = "PUT /docs/{n}"
	f, votes := newForms(), 0
	f.HandleFunc(save, f.in(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := f.docs[who(r)+"/"+r.PathValue("n")]; !ok {
			votes++ // the hole
			http.NotFound(w, r)
			return
		}
		b, _ := io.ReadAll(r.Body)
		f.docs[who(r)+"/"+r.PathValue("n")] = string(b)
	}))
	s := f.spec(Token{})
	s.Routes, s.Rules = []string{save}, access.Rules{save: access.Owner("doc")}
	s.Requests = map[string]Request{save: {Body: Body{ContentType: "text/plain", Data: Marker}}}
	signed(s)
	reads := map[string]int{}
	inner := s.Target.do
	s.Target = Target{do: func(r *http.Request) exchange {
		out := inner(r)
		if r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/docs/") {
			reads[r.Header.Get("X-Session")]++
			out.body += fmt.Sprintf(" with %d votes", votes)
		}
		return out
	}}
	if r := check(s); !slices.Equal(r.brokenBy(), []string{save}) {
		t.Errorf("want the hole, got:\n%s", r)
	}
	if len(reads) < 12 {
		t.Errorf("only %d readers, so there were no control rounds", len(reads))
	}
	for id, n := range reads {
		if n > 2 {
			t.Errorf("reader %s looked %d times, in more than one round", id, n)
		}
	}
}
