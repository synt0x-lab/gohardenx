package attack

import (
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net/http"
	"net/url"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/gohardenx/access"
)

// Pages that change by chance. A decision that comes from repeating must not depend on luck, so
// each case runs often: with four rounds instead of twelve, some of the runs would be wrong.

// The chance has a seed, so that a run that failed can be repeated.
var chance *rand.Rand

func seed(i int) { chance = rand.New(rand.NewPCG(uint64(i), 1)) } // #nosec G115 G404

func oneOf(texts ...string) string { return texts[chance.IntN(len(texts))] }

const closeDoc = "POST /docs/{n}/close"

// board has a list of all documents for administrators, who may close one. By chance, show
// changes what the list looks like.
type board struct {
	*tiny
	show   func(lines []string) []string
	moves  bool // everybody can move the list on by one, although the answer says no
	open   bool // everybody can close a document, although the answer says no
	once   bool // only the first time for each actor
	closed map[string]bool
	did    map[string]bool
}

func (b board) spec() Spec {
	b.tiny, b.closed, b.did = newTiny(), map[string]bool{}, map[string]bool{}
	from := 0
	lines := func() []string {
		var out []string
		for key, text := range b.docs {
			out = append(out, fmt.Sprintf("<p>%s %s %v</p>", key, text, b.closed[key]))
		}
		slices.Sort(out)
		out = out[max(0, len(out)-6):]
		if b.moves && len(out) > 0 {
			k := from % len(out)
			out = append(slices.Clone(out[k:]), out[:k]...)
		}
		return out
	}
	b.HandleFunc("GET /docs", b.in(func(w http.ResponseWriter, r *http.Request) {
		if who(r) != "root" {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, "All "+strings.Join(b.show(lines()), ""))
	}))
	b.HandleFunc(closeDoc, b.in(func(w http.ResponseWriter, r *http.Request) {
		from++
		if who(r) == "root" || b.open && (!b.once || !b.did[who(r)]) {
			b.did[who(r)] = true
			for key := range b.docs {
				if strings.HasSuffix(key, "/"+r.PathValue("n")) {
					b.closed[key] = true
				}
			}
		}
		if who(r) != "root" {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, "done")
	}))
	s := b.tiny.spec()
	s.Actors = []Actor{s.Actors[0], s.Actors[2]}
	doc := s.Objects["doc"]
	inner := doc.New
	doc.New = func(owner, marker string) (Params, error) { // sorts like the order in which they were made
		p, err := inner(owner, marker)
		delete(b.docs, p[Tail])
		b.docs[fmt.Sprintf("%05d/%s", b.n, p["n"])] = marker
		return p, err
	}
	doc.Read, doc.ReadAs, doc.Missing = "GET /docs", "root", nil
	s.Objects["doc"] = doc
	s.Routes = b.Routes()
	s.Rules["GET /docs"], s.Rules[closeDoc] = access.Roles("admin"), access.Roles("admin").On("doc")
	s.Requests["GET /docs"], s.Requests[closeDoc] = Request{Shows: "All "}, Request{Shows: "done"}
	return s
}

func shuffled(lines []string) []string {
	chance.Shuffle(len(lines), func(i, j int) { lines[i], lines[j] = lines[j], lines[i] })
	return lines
}

// withTip shows twenty words that are chosen by chance.
func withTip(lines []string) []string {
	var words []string
	for range 20 {
		words = append(words, oneOf("sunny ", "rainy "))
	}
	return append(words, lines...)
}

// With a page of a thousand such words, chance must not look like a finding in one run of a thousand.
func TestSurely(t *testing.T) {
	const words = 1000
	if p := words * math.Pow(0.25, surely); p > 1.0/1000 {
		t.Errorf("%d rounds are too few: %g", surely, p)
	}
}

func TestChance(t *testing.T) {
	defer func(d time.Duration) { lookPause = d }(lookPause)
	lookPause = 0
	for name, tt := range map[string]struct {
		b    board
		want string // "" is green
		text string
	}{
		"fixed order":              {board{show: func(l []string) []string { return l }}, "", ""},
		"random order":             {board{show: shuffled}, "", ""},
		"random order and a hole":  {board{show: shuffled, open: true}, roleMissing + " " + crossSiteWrite, ""},
		"random order, works once": {board{show: shuffled, open: true, once: true}, "?", "the object changed after the first attack, but not when it was repeated"},
	} {
		for i := range 15 {
			seed(i)
			r := check(tt.b.spec())
			if got := idsOf(r); got != tt.want && (tt.want == "" || !strings.HasPrefix(tt.want, got)) || !strings.Contains(r.String(), tt.text) {
				t.Fatalf("%s, run %d: want %q, got:\n%s", name, i, tt.want, r)
			}
		}
	}
	// An attack that only changes the order is no harmless page, if the order rarely changes by
	// itself. Two lines that change places never undo what the attack did.
	for i := range 15 {
		seed(i)
		b := board{moves: true, show: func(l []string) []string {
			if len(l) > 1 && chance.IntN(8) == 0 {
				l[0], l[1] = l[1], l[0]
			}
			return l
		}}
		if r := check(b.spec()); r.green() || strings.Contains(r.String(), "failed for an allowed actor") {
			t.Fatalf("a changed order, run %d: green, or the page failed:\n%s", i, r)
		}
	}
	// Text that is chosen by chance can hide a change. That is never a finding, and never green
	// with a hole.
	advised := 0
	for i := range 15 {
		seed(i)
		if r := check(board{show: withTip}.spec()); r.count(broken) > 0 {
			t.Fatalf("a tip, run %d: false alarm:\n%s", i, r)
		} else if strings.Contains(r.String(), "or give a list a fixed order") {
			advised++
		}
		if r := check(board{show: withTip, open: true}.spec()); r.green() {
			t.Fatalf("a tip and a hole, run %d: green:\n%s", i, r)
		}
	}
	if advised == 0 {
		t.Error("nothing says what to do about it")
	}
}

func TestOnlyAttacked(t *testing.T) {
	yes, no, long := []string{"true"}, []string{"false"}, []string{"longer or shorter"}
	for name, tt := range map[string]struct {
		attacked, idle [][]string
		want           bool
	}{
		"only with an attack":    {[][]string{yes, yes}, [][]string{no, no}, true},
		"only without one":       {[][]string{no, no}, [][]string{yes, yes}, false},
		"always":                 {[][]string{yes, yes}, [][]string{yes, yes}, false},
		"not every time":         {[][]string{yes, no}, [][]string{no, no}, false},
		"also without one":       {[][]string{yes, yes}, [][]string{no, yes}, false},
		"longer with an attack":  {[][]string{long, long}, [][]string{{"false", "true"}, {"false", "false"}}, true},
		"longer without one":     {[][]string{{"false", "true"}, {"false", "true"}}, [][]string{long, long}, false},
		"longer and longer":      {[][]string{long, long}, [][]string{long, long}, false},
		"another number of them": {[][]string{{"true", "true"}, {"true", "true"}}, [][]string{{"false", "false", "false"}, {"false", "false", "false"}}, false},
	} {
		if got := onlyAttacked(tt.attacked, tt.idle); got != tt.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// A page that says the same about a foreign and a missing object, and has a word that is chosen by chance.
func TestChanceWithMissing(t *testing.T) {
	alarms := 0
	for _, differs := range []bool{false, true} {
		for i := range 60 {
			seed(i)
			a := newTiny()
			a.HandleFunc("GET /docs/{n}", a.in(func(w http.ResponseWriter, r *http.Request) {
				text, ok := a.docs[who(r)+"/"+r.PathValue("n")]
				switch {
				case ok:
				case differs && slices.ContainsFunc(slices.Collect(func(yield func(string) bool) {
					for k := range a.docs {
						if !yield(k) {
							return
						}
					}
				}), func(k string) bool { return strings.HasSuffix(k, "/"+r.PathValue("n")) }):
					text = "not yours"
				default:
					text = "not found"
				}
				_, _ = io.WriteString(w, text+" "+oneOf("sunny", "rainy"))
			}))
			s := a.spec()
			o := s.Objects["doc"]
			o.Read, o.Missing = "GET /docs/{n}", Params{"n": "999999"}
			s.Objects["doc"] = o
			s.Routes = []string{"GET /docs/{n}"}
			s.Rules = access.Rules{"GET /docs/{n}": access.Owner("doc")}
			r := check(s)
			switch {
			case !differs && r.count(broken) > 0:
				t.Fatalf("false alarm:\n%s", r)
			case differs && r.green():
				t.Fatalf("green:\n%s", r)
			case differs && r.count(broken) > 0:
				alarms++
			}
		}
	}
	if alarms < 50 {
		t.Errorf("only %d of 60 were found", alarms)
	}
}

// The page with the token shows a word that is chosen by chance. It must not hide that the token
// is that of a visitor.
func TestChanceWithToken(t *testing.T) {
	for i := range 60 {
		seed(i)
		_, s := adminForm(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprintf(w, "<h1>%s</h1><input name=csrf value=%s>", oneOf("sunny", "rainy"), newMarker())
		})
		r := check(s)
		for _, name := range []string{"anna", "ben"} {
			if !strings.Contains(r.String(), "the CSRF token of "+name+" may belong to a visitor") {
				t.Fatalf("run %d: no warning about %s:\n%s", i, name, r)
			}
		}
	}
}

// Redirects on a route that writes.
func TestRedirectOnlyWithAName(t *testing.T) {
	own := func(to string) bool {
		return strings.HasPrefix(to, "/") && !strings.HasPrefix(to, "//") && !strings.Contains(to, `\`) && !strings.Contains(to, "\t")
	}
	for name, tt := range map[string]struct {
		param  string
		allow  func(string) bool
		strict bool // another parameter is an error
		in     []string
		want   string
		listed bool
	}{
		"only with next":           {"next", func(string) bool { return true }, false, nil, openRedirect, false},
		"own pages only":           {"next", own, false, nil, "", false},
		"never":                    {"", nil, false, nil, "", false},
		"fails the second time":    {"twice", nil, false, nil, "", true},
		"strict":                   {"next", func(string) bool { return true }, true, nil, "", true},
		"strict, own pages only":   {"next", own, true, []string{"next"}, "", false},
		"strict, but it is named":  {"next", func(string) bool { return true }, true, []string{"next"}, openRedirect, false},
		"unknown name":             {"wohin", func(string) bool { return true }, false, nil, "", false},
		"unknown, but it is named": {"wohin", func(string) bool { return true }, false, []string{"wohin"}, openRedirect, false},
	} {
		for _, inForm := range []bool{false, true} {
			a := newTiny()
			requests, posted := 0, func(r *http.Request) url.Values {
				_ = r.ParseForm()
				if inForm {
					return r.PostForm
				}
				return r.URL.Query()
			}
			a.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
				if requests++; tt.param == "twice" && requests > 1 {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				q := posted(r)
				if tt.strict {
					for k := range q {
						if k != tt.param && k != "name" {
							http.Error(w, "unknown field", http.StatusBadRequest)
							return
						}
					}
				}
				if to := q.Get(tt.param); tt.param != "" && to != "" && tt.allow(to) {
					w.Header().Set("Location", to)
					w.WriteHeader(http.StatusSeeOther)
					return
				}
				_, _ = io.WriteString(w, "welcome")
			})
			s := a.spec()
			s.Routes = []string{"POST /login"}
			s.Rules = access.Rules{"POST /login": access.Public}
			s.Requests = map[string]Request{"POST /login": {Body: Form(url.Values{"name": {"anna"}}), RedirectIn: tt.in}}
			r := check(s)
			if got := idsOf(r); got != tt.want || len(r.redirectRefused) > 0 != tt.listed || strings.Contains(r.String(), "These answered with an error when the usual") != tt.listed {
				t.Errorf("%s, in a form %v: want %q and a list %v, got:\n%s", name, inForm, tt.want, tt.listed, r)
			}
			if tt.want != "" && !strings.Contains(r.String(), "POST /login as anonymous, with ") {
				t.Errorf("%s: %s", name, r)
			}
		}
	}
}

// Texts that say what to do.
func TestAdvice(t *testing.T) {
	// The request has the marker, but the page that is read back is about something else.
	a := newTiny().withDocs(true)
	const comment = "POST /spaces/{space}/docs/{n}/comments"
	a.HandleFunc(comment, a.in(func(w http.ResponseWriter, r *http.Request) {
		if who(r) != r.PathValue("space") {
			http.NotFound(w, r)
		}
	}))
	s := docsSpec(a)
	s.Routes, s.Rules[comment] = a.Routes(), access.Owner("doc")
	const other, plain = "the request sends attack.Marker, but Read of doc (GET /spaces/{space}/docs/{n}) does not show it", "send attack.Marker in the body, or"
	for _, tt := range []struct {
		q    Request
		want string
		not  string
	}{
		{Request{Body: JSON(map[string]string{"text": Marker})}, other, plain},
		{Request{Query: map[string]string{"text": Marker}}, other, plain},
		{Request{Body: JSON(map[string]string{"text": "x"})}, plain, other},
	} {
		s.Requests[comment] = tt.q
		if r := check(s); !strings.Contains(r.String(), tt.want) || strings.Contains(r.String(), tt.not) || idsOf(r) != "?" {
			t.Errorf("want %q, got:\n%s", tt.want, r)
		}
	}

	// A rule for a role names no object, but the route has an ID.
	b := newTiny()
	b.HandleFunc("GET /users/{name}", b.in(func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) }))
	s = b.spec()
	s.Rules["GET /users/{name}"] = access.Roles("admin")
	const on = `the rule names no object; if {name} is one, such as an account, add .On("account") to the rule`
	if r := check(s); !strings.Contains(r.String(), on) {
		t.Errorf("no word about On:\n%s", r)
	}
	s.Rules["GET /users/{name}"] = access.Roles("admin").On("doc")
	if r := check(s); strings.Contains(r.String(), on) || !strings.Contains(r.String(), "return it from the New of the object") {
		t.Errorf("the rule has an object:\n%s", r)
	}
}

// A request ends an account that a later attack needs.
func TestLoginEndedLater(t *testing.T) {
	a := newTiny()
	gone := map[string]bool{}
	a.HandleFunc("POST /b/disable/{name}", a.in(func(w http.ResponseWriter, r *http.Request) {
		if who(r) != "root" {
			http.NotFound(w, r)
			return
		}
		gone[r.PathValue("name")] = true
		_, _ = io.WriteString(w, "disabled")
	}))
	for _, p := range []string{"POST /0", "POST /a", "GET /c", "POST /d"} {
		a.HandleFunc(p, a.in(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "fine") }))
	}
	run := func(how string) string {
		clear(gone)
		s := a.spec()
		s.Rules["POST /b/disable/{name}"] = access.Roles("admin")
		s.Requests["POST /b/disable/{name}"] = Request{Params: Params{"name": "ben"}, Shows: "disabled"}
		for _, p := range []string{"POST /0", "POST /a", "GET /c", "POST /d"} {
			s.Rules[p] = access.SignedIn
		}
		if how == "from the start" {
			gone["ben"] = true
		}
		do := s.Target.do
		s.Target.do = func(r *http.Request) exchange {
			if gone[who(r)] && how != "error" {
				return exchange{status: http.StatusUnauthorized}
			}
			return do(r)
		}
		login := s.Actors[1].Login
		s.Actors[1].Login = func() (Auth, error) {
			if gone["ben"] && how == "error" {
				return nil, Printable("the account is disabled", nil)
			}
			return login()
		}
		return check(s).String()
	}
	const before = "; it worked before in this run, so an earlier request may have ended it or changed the account"
	for how, title := range map[string]string{"dead": "the login of ben is not alive", "error": "ben could not sign in", "from the start": "the login of ben is not alive"} {
		text := run(how)
		if strings.Count(text, title) != 1 {
			t.Errorf("%s: want one %q, got:\n%s", how, title, text)
		}
		said := strings.Contains(text, before+". Since then, the last to write was POST /b/disable/{name}, before it POST /a\n")
		if said != (how != "from the start") || how == "from the start" && strings.Contains(text, before) {
			t.Errorf("%s: what may have ended the login: %v\n%s", how, said, text)
		}
	}
}

// Go would print the value of a panic, and stop every other test.
func TestPanicsAreWithheld(t *testing.T) {
	type token struct{ secret string }
	for _, value := range []any{"secret-text", fmt.Errorf("secret-error"), token{"secret-field"}, any(new(token))} {
		for _, where := range []string{"Login", "Auth", "New", "Refusals"} {
			a := newTiny()
			a.HandleFunc("GET /docs/{n}", a.in(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "no") }))
			s := a.spec()
			s.Rules["GET /docs/{n}"] = access.Owner("doc")
			switch where {
			case "Login":
				s.Actors[0].Login = func() (Auth, error) { panic(value) }
			case "Auth":
				s.Actors[0].Login = func() (Auth, error) { return func(*http.Request) error { panic(value) }, nil }
			case "New":
				o := s.Objects["doc"]
				o.New = func(string, string) (Params, error) { panic(value) }
				s.Objects["doc"] = o
			case "Refusals":
				s.Refusals = func(string) []Refusal { panic(value) }
			}
			r := check(s)
			want := fmt.Sprintf("panicked with a %T; its text is withheld", value)
			if r.green() || !strings.Contains(r.String(), where) || !strings.Contains(r.String(), want) || strings.Contains(r.String(), "secret-") {
				t.Errorf("%s: want %q and no secret, got:\n%s", where, want, r)
			}
		}
	}
	// t.FailNow ends the test as before: it is no panic.
	ended := make(chan bool)
	go func() {
		returned := false
		defer func() { ended <- !returned }()
		_ = caught(func() error { runtime.Goexit(); return nil })
		returned = true
	}()
	if !<-ended {
		t.Error("runtime.Goexit was swallowed")
	}
	// The Spec of the caller keeps its own functions.
	s := newTiny().spec()
	calls := 0
	s.Actors[0].Login = func() (Auth, error) { calls++; panic("x") }
	check(s)
	func() {
		defer func() { _ = recover() }()
		_, _ = s.Actors[0].Login()
		t.Error("the caller's Login no longer panics")
	}()
	if calls < 2 {
		t.Error("Login was not called")
	}
}
