package attack

import (
	"bytes"
	"encoding/json"
	"flag"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/gohardenx/access"
)

var (
	update = flag.Bool("update", false, "write attacks.json anew")
	before = flag.String("released-before", "", "testdata/released.txt of the last release, to compare with")
)

// attacks.json is what other programs read. It says the same as the code.
func TestAttacksJSON(t *testing.T) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	err := enc.Encode(map[string]any{
		"schema":    1,
		"about":     "The attacks of gohardenx. Ignore fields that you do not know: later versions may add some. An ID never changes its meaning, but titles and texts may change.",
		"standards": map[string]string{"owasp_top10": "2025", "asvs": "5.0.0"},
		"attacks":   catalog,
	})
	if err != nil {
		t.Fatal(err)
	}
	if *update {
		if err := os.WriteFile("attacks.json", b.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile("attacks.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, b.Bytes()) {
		t.Error("attacks.json does not fit the code; run: go test ./attack -run TestAttacksJSON -update")
	}
}

func TestCatalog(t *testing.T) {
	cwe, owasp, asvs := regexp.MustCompile(`^CWE-[1-9][0-9]*$`), regexp.MustCompile(`^A(0[1-9]|10):2025$`), regexp.MustCompile(`^v5\.0\.0-[1-9][0-9]*\.[1-9][0-9]*\.[1-9][0-9]*$`)
	version := regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)
	ids, titles, skips := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, e := range catalog {
		if !idShape.MatchString(e.ID) || ids[e.ID] || titles[e.Title] || e.Title == "" {
			t.Errorf("%s: bad or used twice", e.ID)
		}
		ids[e.ID], titles[e.Title] = true, true
		if len(e.CWE) == 0 || len(e.OWASP) == 0 || e.ASVS == nil || e.Skip == nil || e.Proves == "" || e.DoesNotProve == "" ||
			!version.MatchString(e.Since) || e.Retired != "" && !version.MatchString(e.Retired) {
			t.Errorf("%s: something is missing", e.ID)
		}
		for _, v := range e.CWE {
			if !cwe.MatchString(v) {
				t.Errorf("%s: %s", e.ID, v)
			}
		}
		for _, v := range e.OWASP {
			if !owasp.MatchString(v) {
				t.Errorf("%s: %s", e.ID, v)
			}
		}
		for _, v := range e.ASVS {
			if !asvs.MatchString(v.ID) || v.Covers != "part" {
				t.Errorf("%s: %v", e.ID, v)
			}
		}
		for _, key := range e.Skip {
			if checkKey(key) != key {
				t.Errorf("%s: NotChecked has no %s", e.ID, key)
			}
			skips[key] = true
		}
	}
	for _, c := range headerChecks {
		if e := attackByID(c.id); !slices.Equal(e.Skip, []string{Headers, c.name}) {
			t.Errorf("%s: skipped by %q", c.id, e.Skip)
		}
	}
	if len(skips) != len(headerChecks)+4 {
		t.Errorf("not every key of NotChecked is named: %v", skips)
	}
}

// A finding that says that an attack succeeded has an ID, because only proven makes one.
func TestOnlyProvenMakesFindings(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	made := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range file.Decls {
			f, _ := d.(*ast.FuncDecl)
			ast.Inspect(d, func(n ast.Node) bool {
				var value ast.Expr
				switch n := n.(type) {
				case *ast.KeyValueExpr:
					value = n.Value
				case *ast.AssignStmt:
					value = n.Rhs[0]
				}
				if id, ok := value.(*ast.Ident); ok && id.Name == "broken" {
					made++
					if f == nil || f.Name.Name != "proven" {
						t.Errorf("%s makes a broken finding without proven", name)
					}
				}
				return true
			})
		}
	}
	if made != 1 {
		t.Errorf("found %d places, want 1", made)
	}
}

// faultyApps returns an application for every attack, with the fault that it is about.
func faultyApps(t *testing.T) map[string]Spec {
	t.Helper()
	docs := func(rule access.Rule) Spec {
		s := docsSpec(newTiny().withDocs(true))
		s.Rules[getDoc] = rule
		return s
	}
	hello := func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("top secret")) }
	open := func(rule access.Rule) Spec {
		s := oneRoute("GET /open", rule, newTiny().in(hello))
		s.Requests["GET /open"] = Request{Shows: "top secret"}
		return s
	}
	written := func(refused func(*http.Request) bool) Spec {
		a, s := editor("POST")
		return withLogin(s, refuse(refused, a), "cookie")
	}
	without := func(name, value string) Spec {
		return answering(func(_ string, h http.Header) {
			if h.Get(name) != "" {
				h.Set(name, value)
			}
		}, true)
	}
	leaking := newTiny().withDocs(true)
	leaks := docsSpec(leaking)
	leaks.Target = Handler(leaking.with404(true))
	anyMethod := newTiny()
	anyMethod.HandleFunc("/export", anyMethod.in(hello))
	methods := anyMethod.spec()
	methods.Rules["GET /export"] = access.SignedIn
	noRule := open(access.SignedIn)
	delete(noRule.Rules, "GET /open")

	faulty := map[string]Spec{
		visitorGetsIn:  withHole(),
		roleMissing:    open(access.Roles("admin")),
		ownerRole:      docs(access.Owner("doc").WithRole("user")),
		foreignObject:  docsSpec(newTiny().withDocs(false)),
		mixedIDs:       newTracker("child", false).spec(),
		leakingList:    lister(func(string, string) bool { return true }, func(s string) string { return s }),
		foreignShows:   leaks,
		nobodyMay:      open(access.Nobody),
		crossSiteWrite: written(func(*http.Request) bool { return false }),
		subdomainWrite: written(func(r *http.Request) bool { return !strings.HasSuffix(r.Header.Get("Origin"), "localhost") }),
		getWrites:      opened(func(s map[string]string, key string) { s[key] = "cancelled" }),
		noSniff:        without("X-Content-Type-Options", ""),
		framing:        without("Content-Security-Policy", "default-src 'self'"),
		scriptPolicy:   without("Content-Security-Policy", "frame-ancestors 'none'"),
		referrerPolicy: without("Referrer-Policy", ""),
		storedAnswer:   without("Cache-Control", "private"),
		cookieScript:   without("Set-Cookie", "session=x; Secure; SameSite=Lax"),
		cookieSameSite: without("Set-Cookie", "session=x; Secure; HttpOnly"),
		cookieSecure:   without("Set-Cookie", "session=x; HttpOnly; SameSite=Lax"),
		routeNoRule:    noRule,
		methodNoRule:   methods,
		foreignRead:    around("PUT", crossOrigin(anyOrigin, "GET", true)),
		foreignWrite:   around("PUT", onlyAsked),
		openRedirect:   pageFor(access.SignedIn, "PUT", going(func(string) bool { return true }), plain),
		storedPublic:   pageFor(access.Public, "PUT", greeting, plain),
		otherMethod:    overriding{names: inHeader("X-HTTP-Method-Override"), from: "POST"}.spec(),
		extraField:     profile{take: everyField}.spec(),
		unlimitedBody:  taking(JSON(map[string]string{"a": "b"}), readJSON(0)),
	}
	for id, tt := range sessionFaults {
		a := newLoginApp(t, false)
		tt.fault(a)
		faulty[id] = a.spec()
	}
	for id, fault := range loginFaults {
		a := newFormApp(t, false)
		fault(a)
		faulty[id] = a.spec()
	}
	forgets := newOverdueApp(t, false)
	forgets.keepsExpired = account
	faulty[afterExpire] = forgets.spec()
	badLink, liveLink := newLinkApp("query"), newLinkApp("query", liveCode)
	badLink.opens = linkFaults["what cannot be read opens it"].opens
	faulty[withoutRightCode], faulty[foreignCode] = badLink.spec(), liveLink.spec()
	faulty[limitOverrun] = newTicketApp(false).spec()
	writesAll, all := newLoginApp(t, false).spec(), &logbook{}
	all.logging(&writesAll, func(r *http.Request, _ http.Header) string { return r.Header.Get("Cookie") })
	faulty[secretInLog] = writesAll
	anyHost := newTiny().spec()
	anyHost.Hosts = []string{"app.example.com"}
	faulty[foreignHostAnswered] = anyHost
	for id, set := range map[string]func(*http.Server){
		slowHeaders: eachRequest(0, time.Minute, time.Minute),
		slowBody: func(s *http.Server) {
			s.ReadHeaderTimeout, s.WriteTimeout, s.IdleTimeout = time.Minute, time.Minute, time.Minute
		},
		slowAnswer: func(s *http.Server) { s.ReadTimeout = time.Minute },
		idleClient: func(s *http.Server) { s.ReadTimeout, s.WriteTimeout, s.IdleTimeout = time.Minute, time.Minute, -1 },
	} {
		faulty[id], _ = served(set)
	}
	return faulty
}

// Every attack succeeds against an application with the fault that it is about, and the
// report shows its ID.
func TestEveryAttackSucceeds(t *testing.T) {
	faulty := faultyApps(t)
	for _, e := range catalog {
		spec, ok := faulty[e.ID]
		if e.Retired != "" {
			continue
		}
		if !ok {
			t.Errorf("%s: no application has this fault", e.ID)
			continue
		}
		r := check(spec)
		if !slices.ContainsFunc(r.findings, func(f *finding) bool { return f.verdict == broken && f.id == e.ID }) ||
			!strings.Contains(r.String(), "\nBROKEN  "+e.ID+"  ") {
			t.Errorf("%s: the attack did not succeed:\n%s", e.ID, r)
		}
		for _, f := range r.findings {
			if !hasWhat(f) {
				t.Errorf("%s: whether the ID says what succeeded is wrong: %q", f.id, f.what)
			}
			if known := attackByID(f.id); f.verdict == broken && (f.id != e.ID || known == nil || f.cwe != known.CWE[0]) {
				t.Errorf("%s: also found %s %s:\n%s", e.ID, f.id, f.cwe, r)
			}
		}
	}
}

func releasedLines(text string) []string {
	var out []string
	for line := range strings.Lines(text) {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			out = append(out, line)
		}
	}
	return out
}

// lostIDs returns what is wrong with the list of released IDs.
func lostIDs(old, now []string) []string {
	var out []string
	for _, line := range old {
		if !slices.Contains(now, line) {
			out = append(out, "changed or removed: "+line)
		}
	}
	seen := map[string]bool{}
	for _, line := range now {
		id, meaning, _ := strings.Cut(line, " ")
		if attackByID(id) == nil || seen[id] || strings.TrimSpace(meaning) == "" {
			out = append(out, "not in the catalog, twice, or without a meaning: "+line)
		}
		seen[id] = true
	}
	return out
}

// The file alone cannot show that a line is gone. So the release process compares it
// with that of the last release: -released-before.
func TestReleasedIDs(t *testing.T) {
	read := func(name string) []string {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return releasedLines(string(b))
	}
	var old []string
	if *before != "" {
		old = read(*before)
	}
	for _, problem := range lostIDs(old, read("testdata/released.txt")) {
		t.Error(problem)
	}

	a, b := foreignObject+" a foreign object", mixedIDs+" mixed IDs"
	for name, tt := range map[string]struct {
		old, now []string
		want     int
	}{
		"first": {nil, []string{a}, 0}, "added": {[]string{a}, []string{a, b}, 0}, "same": {[]string{a, b}, []string{b, a}, 0},
		"removed": {[]string{a, b}, []string{a}, 1}, "new meaning": {[]string{a}, []string{foreignObject + " something else"}, 1},
		"unknown": {nil, []string{"GHX-ACCESS-99 x"}, 1}, "twice": {nil, []string{a, a}, 1}, "no meaning": {nil, []string{foreignObject}, 1},
	} {
		if got := lostIDs(tt.old, tt.now); len(got) != tt.want {
			t.Errorf("%s: %q", name, got)
		}
	}
	if got := releasedLines("# x\n\n " + a + " \n"); !slices.Equal(got, []string{a}) {
		t.Errorf("read %q", got)
	}
}

func TestExceptionNamesTheID(t *testing.T) {
	onDay(t, "2027-01-01 12:00:00")
	for _, e := range catalog {
		for _, title := range []string{e.Title, e.Title + " [" + e.CWE[0] + "]"} {
			if got := badFinding(title); got != "its ID is a title, which may change; use "+e.ID {
				t.Errorf("%q: %q", title, got)
			}
		}
		if got := badFinding(e.ID); got != "" {
			t.Errorf("%s: %q", e.ID, got)
		}
	}
	for finding, want := range map[string]string{
		"1 route has no rule that says who may use it":                "may change; use " + routeNoRule,
		"12 routes have no rule that says who may use them [CWE-862]": "may change; use " + routeNoRule,
		"GHX-ACCESS-99": "its ID does not exist: GHX-ACCESS-99",
	} {
		s := withHole()
		e := accepted()
		e.ID = finding
		s.Exceptions = []Exception{e}
		if r := check(s); r.green() || !strings.Contains(r.String(), "bad exception number 1") || !strings.Contains(r.String(), want) {
			t.Errorf("%q: want %q, got:\n%s", finding, want, r)
		}
	}
	// Anything else could be the title of an inconclusive finding. It fits nothing.
	for _, finding := range []string{"ghx-access-04", "GHX-ACCESS-01 ", "x"} {
		s := withHole()
		e := accepted()
		e.ID = finding
		s.Exceptions = []Exception{e}
		if r := check(s); r.count(broken) != 1 || !strings.Contains(r.String(), "an exception is not needed") {
			t.Errorf("%q: want both red, got:\n%s", finding, r)
		}
	}
	old := catalog
	t.Cleanup(func() { catalog = old })
	catalog = slices.Clone(old)
	catalog[0].Retired = "v0.9.0"
	if got := badFinding(visitorGetsIn); !strings.Contains(got, "not tried since v0.9.0") {
		t.Errorf("retired: %q", got)
	}
}

// A route that cannot be judged has no ID, so its exception names the title. If the
// route turns out broken, it is red again.
func TestExceptionForInconclusive(t *testing.T) {
	onDay(t, "2027-01-01 12:00:00")
	s := oneRoute("GET /export", access.Roles("admin"), func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("rows")) })
	r := check(s)
	if len(r.findings) != 1 || r.findings[0].verdict != inconclusive {
		t.Fatalf("want one inconclusive finding, got:\n%s", r)
	}
	f := r.findings[0]
	s.Exceptions = []Exception{{Route: "GET /export", ID: f.title, Actors: f.actors, Reason: "looked at it", Until: "2027-01-31"}}
	wantGreen(t, s)
	s.Requests["GET /export"] = Request{Shows: "rows"}
	if r := check(s); r.count(broken) == 0 || r.count(inconclusive) == 0 {
		t.Errorf("want the hole and the exception red, got:\n%s", r)
	}
}
