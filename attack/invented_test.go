package attack

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
)

const account1, report1, note1 = "GET /account", "GET /report", "GET /notes/{id}"

// inventedApp keeps its sessions in a map. unknown is what it does with a cookie that is not in there. If that returns
// true, the request goes on for a user without a name.
type inventedApp struct {
	mux      *http.ServeMux
	sessions map[string]string // names by token
	notes    map[string][2]string
	unknown  func(w http.ResponseWriter, r *http.Request) (goOn bool)
	visitor  http.HandlerFunc
	open     map[string]bool // paths that ask only whether there is a cookie
	real     []string        // every value that a user got
	sent     []string        // every other one, with the path
	logins   int
	cookie   string
	token    func() string
}

func newInventedApp(unknown func(w http.ResponseWriter, r *http.Request) bool) *inventedApp {
	a := &inventedApp{mux: http.NewServeMux(), sessions: map[string]string{}, notes: map[string][2]string{}, unknown: unknown, cookie: "session", token: rand.Text, open: map[string]bool{},
		visitor: func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "sign in", http.StatusUnauthorized) }}
	page := func(pattern string, h func(w http.ResponseWriter, r *http.Request, name string)) {
		a.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			c, err := r.Cookie(a.cookie)
			if err != nil {
				a.visitor(w, r)
				return
			}
			name, known := a.sessions[c.Value]
			if !known {
				a.sent = append(a.sent, r.URL.Path+" "+c.Value)
				if !a.open[r.URL.Path] && !a.unknown(w, r) {
					return
				}
			}
			h(w, r, name)
		})
	}
	page(account1, func(w http.ResponseWriter, _ *http.Request, name string) {
		_, _ = fmt.Fprintf(w, "<h1>Your account</h1>I am %s!", name)
	})
	page(report1, func(w http.ResponseWriter, _ *http.Request, name string) {
		if name != "root" && name != "" {
			http.Error(w, "not for you", http.StatusForbidden)
			return
		}
		_, _ = io.WriteString(w, "<h1>Secret report</h1>")
	})
	page(note1, func(w http.ResponseWriter, r *http.Request, name string) {
		n, ok := a.notes[r.PathValue("id")]
		if !ok || name != "" && n[0] != name {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, n[1])
	})
	return a
}

func (a *inventedApp) spec() Spec {
	actor := func(name, role string) Actor {
		return Actor{Name: name, Role: role, Sees: "I am " + name + "!", Login: func() (Auth, error) {
			a.logins++
			token := a.token()
			a.sessions[token], a.real = name, append(a.real, token)
			return func(r *http.Request) error { r.AddCookie(&http.Cookie{Name: a.cookie, Value: token}); return nil }, nil
		}}
	}
	return Spec{
		NotChecked: []NotChecked{{Headers, "not what these tests are about"}, {Cookies, "same"}, {NoStore, "same"}},
		Target:     Handler(a.mux), Routes: []string{account1, report1, note1}, LoginCheck: account1,
		Actors: []Actor{actor("anna", "user"), actor("ben", "user"), actor("root", "admin")},
		Rules:  access.Rules{account1: access.SignedIn, report1: access.Roles("admin"), note1: access.Owner("note")},
		Requests: map[string]Request{
			account1: {Shows: "Your account"}, report1: {Shows: "Secret report"},
		},
		Objects: map[string]Object{"note": {New: func(owner, marker string) (Params, error) {
			id := fmt.Sprint(len(a.notes) + 1)
			a.notes[id] = [2]string{owner, marker}
			return Params{"id": id}, nil
		}, Missing: Params{"id": "0"}}},
	}
}

func status(code int, text string) func(http.ResponseWriter, *http.Request) bool {
	return func(w http.ResponseWriter, _ *http.Request) bool {
		w.WriteHeader(code)
		_, _ = io.WriteString(w, text)
		return false
	}
}

func leadsTo(address func(*http.Request) string) func(http.ResponseWriter, *http.Request) bool {
	return func(w http.ResponseWriter, r *http.Request) bool {
		http.Redirect(w, r, address(r), http.StatusSeeOther)
		return false
	}
}

// inventedOnly returns the lines about the invented session, such as "BROKEN GET /account".
func inventedOnly(r *report) []string {
	var out []string
	for _, f := range r.findings {
		if slices.Contains(f.actors, InvalidSession) {
			out = append(out, string(f.verdict)+" "+f.route)
		}
	}
	slices.Sort(out)
	return out
}

func TestInventedSession(t *testing.T) {
	all := []string{account1, note1, report1}
	each := func(what string) (out []string) {
		for _, route := range all {
			out = append(out, what+" "+route)
		}
		return out
	}
	goOn := func(http.ResponseWriter, *http.Request) bool { return true }
	noShows := func(s *Spec) { delete(s.Requests, account1) }
	limit := func(after int) func(*inventedApp) {
		return func(a *inventedApp) {
			n := 0
			a.unknown = func(w http.ResponseWriter, _ *http.Request) bool {
				if n++; n > after {
					w.WriteHeader(http.StatusTooManyRequests)
				} else {
					w.WriteHeader(http.StatusUnauthorized)
				}
				return false
			}
		}
	}
	ban := func(after int) func(*inventedApp) { // refuses everybody from then on
		return func(a *inventedApp) {
			n := 0
			a.unknown = func(w http.ResponseWriter, _ *http.Request) bool {
				if n++; n == after {
					a.mux = http.NewServeMux()
				}
				w.WriteHeader(http.StatusUnauthorized)
				return false
			}
		}
	}
	for name, tt := range map[string]struct {
		unknown  func(http.ResponseWriter, *http.Request) bool
		app      func(*inventedApp)
		spec     func(*Spec)
		want     []string // findings
		held     int      // of the three routes
		untried  []string
		failed   []string
		failedAs int
	}{
		"refused":                   {unknown: status(401, "sign in"), held: 3},
		"not found":                 {unknown: status(404, ""), held: 3},
		"lets everybody in":         {unknown: goOn, want: each("BROKEN")},
		"one page asks for less":    {unknown: status(401, ""), app: func(a *inventedApp) { a.open["/report"] = true }, want: []string{"BROKEN " + report1}, held: 2},
		"one page asks for less, 2": {unknown: leadsTo(func(*http.Request) string { return "/login" }), app: func(a *inventedApp) { a.open["/account"] = true }, want: []string{"BROKEN " + account1, "INCONCLUSIVE " + note1, "INCONCLUSIVE " + report1}},
		"one object is open": {unknown: status(401, ""), app: func(a *inventedApp) {
			a.unknown = func(w http.ResponseWriter, r *http.Request) bool {
				if strings.HasPrefix(r.URL.Path, "/notes/") {
					return true
				}
				w.WriteHeader(http.StatusUnauthorized)
				return false
			}
		}, want: []string{"BROKEN " + note1}, held: 2},
		"redirect that says why":  {unknown: leadsTo(func(*http.Request) string { return "/login?expired=1" }), held: 3},
		"redirect with the page":  {unknown: leadsTo(func(r *http.Request) string { return "/login?expired=1&next=" + r.URL.Path }), held: 3},
		"redirect somewhere else": {unknown: leadsTo(func(r *http.Request) string { return "/elsewhere" + strings.Repeat("/x", len(r.URL.Path)) }), held: 1, want: []string{"INCONCLUSIVE " + note1, "INCONCLUSIVE " + report1}},
		// Its own page with 200. LoginCheck has Shows, which that page lacks, or the page is the same at another address.
		"page":           {unknown: status(200, "Your session is over"), held: 3},
		"page, no Shows": {unknown: status(200, "Your session is over"), spec: noShows, held: 3},
		"page with a token": {unknown: func(w http.ResponseWriter, _ *http.Request) bool {
			_, _ = fmt.Fprintf(w, "<p>Your session is over</p><i>%s</i>", rand.Text())
			return false
		}, spec: noShows, held: 3},
		"page, only LoginCheck": {unknown: status(200, "Your session is over"), spec: func(s *Spec) { noShows(s); onlyRoute(s, account1) }, want: []string{"INCONCLUSIVE " + account1}},
		"page on LoginCheck, other": {unknown: func(w http.ResponseWriter, r *http.Request) bool {
			_, _ = io.WriteString(w, "Hello, on "+strings.ToUpper(r.URL.Path[1:3]))
			return false
		}, spec: noShows, want: each("INCONCLUSIVE")},
		"empty list, no Shows": {unknown: status(200, "[]\n"), spec: noShows, want: each("INCONCLUSIVE")},
		"no body, no Shows":    {unknown: status(200, ""), spec: noShows, want: each("INCONCLUSIVE")},
		"page of the visitor": {unknown: status(200, "Welcome"), app: func(a *inventedApp) {
			a.visitor = func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "Welcome") }
		}, spec: noShows, held: 3},
		"page in Refusals": {unknown: status(200, "Over"), spec: func(s *Spec) {
			noShows(s)
			onlyRoute(s, account1)
			s.Refusals = func(actor string) []Refusal {
				if actor != Anonymous && actor != "anna" && actor != "ben" && actor != "root" {
					panic("unknown actor " + actor)
				}
				return []Refusal{{Body: "Over"}}
			}
		}, held: 1},
		"greets a user without a name": {unknown: goOn, spec: func(s *Spec) { s.Requests = map[string]Request{} }, want: []string{"BROKEN " + note1, "INCONCLUSIVE " + account1, "INCONCLUSIVE " + report1}},
		"LoginCheck lets everybody in, and others lead there": {unknown: status(200, "<h1>Your account</h1>Hello!"), spec: func(s *Spec) { delete(s.Requests, report1) },
			want: []string{"BROKEN " + account1, "INCONCLUSIVE " + note1, "INCONCLUSIVE " + report1}},
		"everybody is the same user": {unknown: status(200, "<h1>Your account</h1>I am anna!"), spec: noShows, want: each("INCONCLUSIVE")},
		// The three that an application may do besides.
		"new empty session": {unknown: func(w http.ResponseWriter, _ *http.Request) bool {
			http.SetCookie(w, &http.Cookie{Name: "session", Value: rand.Text(), Path: "/"})
			http.Error(w, "sign in", http.StatusUnauthorized)
			return false
		}, held: 3},
		"new empty session, redirect": {unknown: func(w http.ResponseWriter, r *http.Request) bool {
			http.SetCookie(w, &http.Cookie{Name: "session", Value: rand.Text(), Path: "/"})
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return false
		}, held: 3},
		"takes the cookie away, start page": {unknown: func(w http.ResponseWriter, _ *http.Request) bool {
			http.SetCookie(w, &http.Cookie{Name: "session", MaxAge: -1, Path: "/"})
			_, _ = io.WriteString(w, "<h1>Welcome to our shop</h1>")
			return false
		}, spec: noShows, held: 3},
		"limit at once":           {app: limit(0), failed: all, failedAs: 429, untried: all[1:]},
		"limit after LoginCheck":  {app: limit(2), failed: all, failedAs: 429, untried: all[1:]},
		"limit after a route":     {app: limit(3), failed: all, failedAs: 429, held: 1, untried: all[2:]},
		"limit that never begins": {app: limit(99), held: 3},
		"refuses everybody then":  {app: ban(3), untried: all},
		"refuses everybody later": {app: ban(4), held: 1, untried: all[1:]},
		// Errors.
		"500 everywhere": {unknown: status(500, ""), failed: all, failedAs: 500},
		"500 on one page": {unknown: func(w http.ResponseWriter, r *http.Request) bool {
			w.WriteHeader(map[bool]int{true: 500, false: 401}[r.URL.Path == "/report"])
			return false
		}, held: 2, want: []string{"INCONCLUSIVE " + report1}},
		"500 on one page, for everybody now": {app: func(a *inventedApp) {
			a.unknown = func(w http.ResponseWriter, r *http.Request) bool {
				a.visitor(w, r)
				return false
			}
			a.visitor = func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(map[bool]int{true: 500, false: 401}[r.URL.Path == "/report" && len(a.sent) > 0])
			}
		}, held: 2, failed: all[2:], failedAs: 500},
		"500 on LoginCheck": {unknown: func(w http.ResponseWriter, r *http.Request) bool {
			w.WriteHeader(map[bool]int{true: 500, false: 401}[r.URL.Path == "/account"])
			return false
		}, failed: all[:1], failedAs: 500, held: 2},
		"500 on LoginCheck, another page is open": {unknown: status(500, ""), app: func(a *inventedApp) { a.open["/report"] = true }, want: []string{"BROKEN " + report1}, failed: all[:2], failedAs: 500},
	} {
		t.Run(name, func(t *testing.T) {
			a := newInventedApp(tt.unknown)
			if tt.app != nil {
				tt.app(a)
			}
			s := a.spec()
			s.Target = Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { a.mux.ServeHTTP(w, r) }))
			if tt.spec != nil {
				tt.spec(&s)
			}
			defer func(f func(*report)) { beforeInvented = f }(beforeInvented)
			before := 0
			beforeInvented = func(r *report) { before = r.held }
			run := check(s)
			if i := slices.IndexFunc(run.findings, func(f *finding) bool { return !hasWhat(f) }); i >= 0 {
				t.Errorf("%s does not say what succeeded: %q", run.findings[i].route, run.findings[i].what)
			}
			if got := inventedOnly(run); !slices.Equal(got, tt.want) || len(run.findings) != len(tt.want) {
				t.Errorf("want %q, got %q:\n%s", tt.want, got, run)
			}
			var failed []string
			for _, route := range tt.failed {
				if !slices.Contains(tt.untried, route) {
					failed = append(failed, fmt.Sprintf("%s: %d", route, tt.failedAs))
				}
			}
			if tt.failedAs == 429 && tt.held == 1 {
				failed = failed[1:]
			}
			if !slices.Equal(run.inventedUntried, tt.untried) || !slices.Equal(run.inventedFailed, failed) || run.inventedNone {
				t.Errorf("untried %q, want %q; failed %q, want %q", run.inventedUntried, tt.untried, run.inventedFailed, failed)
			}
			if held := run.held - before; held != tt.held {
				t.Errorf("%d held, want %d:\n%s", held, tt.held, run)
			}
			wantNoValues(t, a, run.String())
			if len(a.sent) == 0 {
				t.Error("no invented value was sent")
			}
		})
	}
}

func onlyRoute(s *Spec, route string) {
	for _, r := range s.Routes {
		if r != route {
			delete(s.Rules, r)
			delete(s.Requests, r)
		}
	}
	s.Routes, s.Objects = []string{route}, nil
}

// wantNoValues looks for a value of a session cookie, invented or not.
func wantNoValues(t *testing.T, a *inventedApp, text string) {
	t.Helper()
	for _, v := range a.real {
		if strings.Contains(text, v) {
			t.Errorf("the value of a session is shown:\n%s", text)
		}
	}
	for _, v := range a.sent {
		if _, value, _ := strings.Cut(v, " "); strings.Contains(text, value) {
			t.Errorf("an invented value is shown:\n%s", text)
		}
	}
}

// What the report and the summary say, and that an Exception for the new name fits.
func TestInventedSessionInTheReport(t *testing.T) {
	a := newInventedApp(status(401, ""))
	a.open["/report"] = true
	s := a.spec()
	r := check(s)
	text := r.String()
	for _, want := range []string{
		"BROKEN  GHX-ACCESS-01  GET /report: a visitor without a login gets in [CWE-306]\n  actors:   invalid session\n  status:   200\n" +
			"  evidence: the response contained the text in Shows, which only a successful response has. This was with an invented value in the cookie session\n",
		"new:      a visitor with an invented session cookie is new in v0.8.0, so a test that was green before can fail now\n",
		"repeat:   GET /report as a visitor, with an invented value in the cookie session (credentials omitted)\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in\n%s", want, text)
		}
	}
	wantNoValues(t, a, strings.Join(r.brief(), "\n"))
	for name, tt := range map[string]struct {
		actors []string
		green  bool
	}{"its name": {[]string{InvalidSession}, true}, "the visitor": {[]string{Anonymous}, false}} {
		s.Exceptions = []Exception{{Route: report1, ID: "GHX-ACCESS-01", Actors: tt.actors, Reason: "soon", Until: "2999-01-01"}}
		if r := check(s); r.green() != tt.green {
			t.Errorf("%s: green %v, want %v:\n%s", name, r.green(), tt.green, r)
		}
	}
}

// A baseline that accepts the visitor does not accept this one, and a snapshot stays the same.
func TestInventedSessionAndFiles(t *testing.T) {
	inFolder(t)
	build := func(openForVisitor bool) Spec {
		a := newInventedApp(status(401, ""))
		if openForVisitor {
			a.visitor = func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/report" {
					_, _ = io.WriteString(w, "Secret report")
					return
				}
				http.Error(w, "sign in", http.StatusUnauthorized)
			}
		} else {
			a.open["/report"] = true
		}
		s := a.spec()
		s.Baseline = "testdata/baseline.json"
		return s
	}
	runFiles(t, build(true), "baseline")
	if r := runFiles(t, build(true), ""); !r.green() {
		t.Errorf("the baseline does not fit:\n%s", r)
	}
	r := runFiles(t, build(false), "")
	if !slices.Contains(inventedOnly(r), "BROKEN "+report1) {
		t.Errorf("the baseline hides the finding:\n%s", r)
	}
	runFiles(t, build(false), "baseline")
	if r := runFiles(t, build(false), ""); !slices.Contains(inventedOnly(r), "BROKEN "+report1) {
		t.Errorf("an update accepts the finding:\n%s", r)
	}

	a := newInventedApp(status(401, ""))
	s := a.spec()
	s.Snapshot = "testdata/access.json"
	runFiles(t, s, "snapshot")
	if r := runFiles(t, s, ""); !r.green() || strings.Contains(readText(t, s.Snapshot), InvalidSession) {
		t.Errorf("the snapshot is\n%s\nafter\n%s", readText(t, s.Snapshot), r)
	}
	// An accepted finding is in there with its ID, and who it is about is in the Exception.
	a.open["/report"] = true
	s.Exceptions = []Exception{{Route: report1, ID: "GHX-ACCESS-01", Actors: []string{InvalidSession}, Reason: "soon", Until: "2999-01-01"}}
	runFiles(t, s, "snapshot")
	if r := runFiles(t, s, ""); !r.green() || !strings.Contains(readText(t, s.Snapshot), "GHX-ACCESS-01") || strings.Contains(readText(t, s.Snapshot), InvalidSession) {
		t.Errorf("with an Exception, the snapshot is\n%s\nafter\n%s", readText(t, s.Snapshot), r)
	}
}

// Nothing is sent where no session cookie is known, where a visitor may be, or where nobody may.
func TestInventedSessionNotSent(t *testing.T) {
	const none = "Not tried with an invented session cookie: no cookie was recognized"
	s := docsSpec(newTiny().withDocs(true))
	if r := check(s); !r.green() || strings.Count(r.String(), none) != 1 {
		t.Errorf("a header signs in:\n%s", r)
	}
	s = oneRoute("GET /home", access.Public, func(http.ResponseWriter, *http.Request) {})
	onlyRoute(&s, "GET /home")
	s.Rules["GET /home"] = access.Public
	if r := check(s); strings.Contains(r.String(), "invented session cookie") {
		t.Errorf("a public page:\n%s", r)
	}
	for name, tt := range map[string]struct {
		rule access.Rule
		code int
	}{"public": {access.Public, 200}, "nobody": {access.Nobody, 403}} {
		a := newInventedApp(status(401, ""))
		a.mux.HandleFunc("GET /other", func(w http.ResponseWriter, r *http.Request) {
			if c, err := r.Cookie("session"); err == nil && a.sessions[c.Value] == "" {
				t.Errorf("%s: an invented session was sent", name)
			}
			w.WriteHeader(tt.code)
		})
		s := a.spec()
		s.Routes, s.Rules["GET /other"] = append(s.Routes, "GET /other"), tt.rule
		if r := check(s); !r.green() {
			t.Errorf("%s:\n%s", name, r)
		}
	}
	// A page for whoever has a secret link is not tried.
	for where, rule := range map[string]access.Rule{
		"path": access.Link("draft", "code"), "query": access.AnyOf(access.Owner("draft"), access.Link("draft", "code")),
	} {
		s := newLinkApp(where, func(a *linkApp) {
			a.rule = rule
			a.free = func(user string, d *linkDraft) bool { return where == "query" && user == d.owner }
		}).spec()
		do, others := s.Target.do, 0
		s.Target.do = func(r *http.Request) exchange {
			if c, err := r.Cookie("session"); err == nil && knownUser(c.Value) == "" {
				others++
				if strings.HasPrefix(r.URL.Path, "/drafts") {
					t.Errorf("a secret link in the %s had an invented session: %s", where, r.URL.Path)
				}
			}
			return do(r)
		}
		if r := check(s); !r.green() || others == 0 {
			t.Errorf("a secret link in the %s, %d requests:\n%s", where, others, r)
		}
	}
	// A page with a CSRF token is listed.
	a := newInventedApp(status(401, ""))
	s = a.spec()
	q := s.Requests[report1]
	q.Token = Token{From: account1, Field: "csrf"}
	s.Requests[report1] = q
	a.mux.HandleFunc("GET /form", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `<input name="csrf" value="x">`)
	})
	q.Token.From = "GET /form"
	s.Requests[report1] = q
	s.Routes, s.Rules["GET /form"] = append(s.Routes, "GET /form"), access.Public
	if r := check(s); !slices.Equal(r.inventedUntried, []string{report1}) {
		t.Errorf("untried %q:\n%s", r.inventedUntried, r)
	}
}

// No other attack sees what an application does because of an invented session, even if that ends all others.
func TestInventedSessionComesLast(t *testing.T) {
	run := func(ends bool) ([]string, *report) {
		var a *inventedApp
		a = newInventedApp(func(w http.ResponseWriter, _ *http.Request) bool {
			if ends {
				clear(a.sessions)
			}
			w.WriteHeader(http.StatusUnauthorized)
			return false
		})
		s := a.spec()
		at := -1
		defer func(f func(*report)) { beforeInvented = f }(beforeInvented)
		beforeInvented = func(*report) { at = len(a.sent) }
		r := check(s)
		if at != 0 || len(a.sent) == 0 {
			t.Errorf("%d invented values were sent before the last attack, and %d in all", at, len(a.sent))
		}
		return a.sent, r
	}
	_, calm := run(false)
	_, ended := run(true)
	if !calm.green() || calm.String() != ended.String() {
		t.Errorf("without:\n%s\nwith:\n%s", calm, ended)
	}
}

// Each run has another value, of the same form, and it is none of a user.
func TestInventedValues(t *testing.T) {
	seen := map[string]bool{}
	for range 3 {
		a := newInventedApp(status(401, ""))
		check(a.spec())
		mine := map[string]bool{}
		for _, v := range a.sent {
			_, value, _ := strings.Cut(v, " ")
			mine[value] = true
			if len(value) != len(a.real[0]) || slices.Contains(a.real, value) {
				t.Errorf("%d characters, a user has %d; or it is that of a user", len(value), len(a.real[0]))
			}
		}
		if len(mine) != 1 {
			t.Errorf("%d values in one run", len(mine))
		}
		maps.Copy(seen, mine)
	}
	if len(seen) != 3 {
		t.Errorf("%d values in three runs", len(seen))
	}
	r := &runner{}
	r.inventSessions([]map[string]string{{"a": "v1.aaaaaaaaaaaa", "b": "7"}, {}, {"a": "v1.bbbbbbbbbbbb", "b": "8"}, {"c": "9"}})
	if len(r.invented) != 2 {
		t.Fatalf("%d kinds of sessions", len(r.invented))
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	if err := r.invented[0].auth(req); err != nil {
		t.Fatal(err)
	}
	c, err := req.Cookie("a")
	b, err2 := req.Cookie("b")
	if err != nil || err2 != nil || !strings.HasPrefix(c.Value, "v1.") || c.Value == "v1.aaaaaaaaaaaa" || b.Value == "7" || b.Value == "8" {
		t.Errorf("the cookies are %q", req.Header["Cookie"])
	}
}

// While there is a free value of the same form, that is taken.
func TestInventedValuesKeepTheirForm(t *testing.T) {
	var brought []map[string]string
	for i := range 5 {
		brought = append(brought, map[string]string{"session": fmt.Sprint(i)})
	}
	for range 50 {
		r := &runner{}
		r.inventSessions(brought)
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		if err := r.invented[0].auth(req); err != nil {
			t.Fatal(err)
		}
		if c, err := req.Cookie("session"); err != nil || len(c.Value) != 1 || c.Value < "5" || c.Value > "9" {
			t.Fatalf("the cookie is %q", req.Header["Cookie"])
		}
	}
}

func TestInvalidSessionIsNoActor(t *testing.T) {
	for _, change := range []func(*Actor){func(a *Actor) { a.Name = InvalidSession }, func(a *Actor) { a.User = InvalidSession }} {
		s := newInventedApp(status(401, "")).spec()
		change(&s.Actors[0])
		if r := check(s); r.green() || !strings.Contains(r.String(), "bad") {
			t.Errorf("got:\n%s", r)
		}
	}
}

// With another cookie besides, only the one that signs in is invented.
func TestInventedSessionAndOtherCookies(t *testing.T) {
	a := newInventedApp(status(401, ""))
	s := a.spec()
	for i := range s.Actors {
		login := s.Actors[i].Login
		s.Actors[i].Login = func() (Auth, error) {
			auth, err := login()
			return func(r *http.Request) error {
				r.AddCookie(&http.Cookie{Name: "theme", Value: "dark"})
				return errors.Join(err, auth(r))
			}, nil
		}
	}
	do, themes := s.Target.do, 0
	s.Target.do = func(r *http.Request) exchange {
		if c, err := r.Cookie("session"); err == nil && a.sessions[c.Value] == "" {
			if _, err := r.Cookie("theme"); err == nil {
				themes++
			}
		}
		return do(r)
	}
	if r := check(s); !r.green() || themes > 0 || len(a.sent) == 0 {
		t.Errorf("%d requests have another cookie:\n%s", themes, r)
	}
}

// Prove and ProveRoutes notice the loss of the check, and code in its place is reached.
func init() {
	build := func(_ *testing.T, off string) Spec {
		tr := &Trace{}
		a := newInventedApp(func(w http.ResponseWriter, _ *http.Request) bool {
			if off == "" {
				w.WriteHeader(http.StatusUnauthorized)
				return false
			}
			tr.Ran("known-session")
			return true
		})
		s := a.spec()
		s.Trace = tr
		return s
	}
	proofCases["invented session, Prove"] = proofRun{func(t *testing.T) { Prove(t, build, "known-session") }, true,
		[]string{"\nGUARDED  known-session:", "GHX-ACCESS-01  " + report1}, []string{"UNPROVEN", "UNGUARDED"}}
	proofCases["invented session, ProveRoutes"] = proofRun{func(t *testing.T) {
		ProveRoutes(t, build, Proof{Defence: "known-session", Routes: []string{account1, report1, note1}, Runs: []string{"known-session"}})
	}, true, []string{"\nGUARDED  known-session:"}, []string{"UNPROVEN", "UNGUARDED"}}
}

// Ten users have all the digits, so an invented session has another form.
func TestInventedSessionOfShortValues(t *testing.T) {
	a := newInventedApp(status(401, ""))
	s := a.spec()
	s.Actors = nil
	for i := range 10 {
		name, value := fmt.Sprintf("user%d", i), fmt.Sprint(i)
		role := "user"
		if i == 0 {
			name, role = "root", "admin"
		}
		s.Actors = append(s.Actors, Actor{Name: name, Role: role, Sees: "I am " + name + "!", Login: func() (Auth, error) {
			a.sessions[value] = name
			return func(r *http.Request) error { r.AddCookie(&http.Cookie{Name: "session", Value: value}); return nil }, nil
		}})
	}
	r := check(s)
	if !r.green() || len(a.sent) == 0 {
		t.Errorf("%d requests had an unknown session:\n%s", len(a.sent), r)
	}
}

// A page with the status of an error may have the text in Shows too, and the report says so.
func TestInventedSessionShowsOnAnError(t *testing.T) {
	const note = "401 is the status of an error. The page of a refusal may have the text in Shows too"
	for _, code := range []int{http.StatusUnauthorized, http.StatusOK} {
		a := newInventedApp(func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path != "/report" {
				w.WriteHeader(http.StatusUnauthorized)
				return false
			}
			w.WriteHeader(code)
			_, _ = io.WriteString(w, "<nav>Secret report</nav>")
			return false
		})
		r := check(a.spec())
		if got := inventedOnly(r); !slices.Equal(got, []string{"BROKEN " + report1}) || strings.Contains(r.String(), note) != (code == http.StatusUnauthorized) {
			t.Errorf("%d: %q\n%s", code, got, r)
		}
	}
}

// The older checks look at the answers to other requests, not at these, so nothing they report changes.
func TestInventedSessionIsNotObserved(t *testing.T) {
	a := newInventedApp(func(w http.ResponseWriter, _ *http.Request) bool {
		h := w.Header()
		clear(h)
		h.Set("Content-Type", "text/html")
		h.Set("Content-Security-Policy", "script-src 'unsafe-inline'")
		h.Add("Set-Cookie", "session=fresh; Path=/")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, "<p>I am anna!</p>")
		return false
	})
	s := a.spec()
	s.NotChecked = nil
	s.Target = Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		a.mux.ServeHTTP(w, r)
	}))
	if r := check(s); !r.green() || len(a.sent) == 0 || len(r.inlineScripts) > 0 {
		t.Errorf("after %d requests, inline scripts on %q:\n%s", len(a.sent), r.inlineScripts, r)
	}
}

// A write is tried as well. What it changes is evidence, and so is the text in Shows.
func TestInventedSessionWrites(t *testing.T) {
	const write = "POST /notes/{id}"
	for name, tt := range map[string]struct {
		unknown func(http.ResponseWriter, *http.Request) bool
		any     bool // every cookie is enough to write
		code    int  // for an unknown session
		token   bool
		want    string
	}{
		"right":        {unknown: status(401, ""), code: 401},
		"any cookie":   {unknown: status(401, ""), any: true, want: "the object was changed or gone"},
		"fails":        {unknown: status(500, ""), code: 500, want: "An invented session cookie led to an error here"},
		"a CSRF token": {unknown: status(401, ""), any: true, token: true, want: "because the request needs a CSRF token"},
	} {
		a := newInventedApp(tt.unknown)
		a.mux.HandleFunc(write, func(w http.ResponseWriter, r *http.Request) {
			c, err := r.Cookie("session")
			id := r.PathValue("id")
			n := a.notes[id]
			switch {
			case err != nil || r.Header.Get("Sec-Fetch-Site") != "same-origin":
				w.WriteHeader(http.StatusUnauthorized)
			case a.sessions[c.Value] == "" && !tt.any:
				w.WriteHeader(tt.code)
			case a.sessions[c.Value] != "" && a.sessions[c.Value] != n[0]:
				w.WriteHeader(http.StatusNotFound)
			default:
				a.notes[id] = [2]string{n[0], r.PostFormValue("text")}
			}
		})
		s := a.spec()
		o := s.Objects["note"]
		o.Read = note1
		s.Objects["note"] = o
		s.Routes, s.Rules[write] = append(s.Routes, write), access.Owner("note")
		q := Request{Body: Form(url.Values{"text": {Marker}})}
		if tt.token {
			a.mux.HandleFunc("GET /form", func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, `<input name="csrf" value="t">`)
			})
			s.Routes, s.Rules["GET /form"] = append(s.Routes, "GET /form"), access.Public
			q.Token = Token{From: "GET /form", Field: "csrf"}
		}
		s.Requests[write] = q
		r := check(s)
		var found []string
		if name == "any cookie" {
			found = []string{"BROKEN " + write}
		}
		if slices.ContainsFunc(r.findings, func(f *finding) bool { return !hasWhat(f) }) {
			t.Errorf("%s: a finding does not say what succeeded:\n%s", name, r)
		}
		if got := inventedOnly(r); !slices.Equal(got, found) || !strings.Contains(r.String(), tt.want) || len(found) > 0 && !strings.Contains(r.String(), "is new in v0.9.0") {
			t.Errorf("%s: want %q and %q, got %q:\n%s", name, found, tt.want, got, r)
		}
	}
}
