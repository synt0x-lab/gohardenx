package attack

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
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

// longer are texts that somebody can put into a report, for what an attack finds: title, impact and
// remediation. They are in the public domain.
var longer = map[string]string{
	visitorGetsIn: "VX-AUTH-10", roleMissing: "VX-AUTHZ-01", ownerRole: "VX-AUTHZ-01", nobodyMay: "VX-AUTHZ-01",
	foreignObject: "VX-IDOR-01", mixedIDs: "VX-IDOR-01", leakingList: "VX-IDOR-01",
	crossSiteWrite: "VX-CSRF-01", subdomainWrite: "VX-CSRF-01", getWrites: "VX-CSRF-01",
	noSniff: "VX-MISC-03", framing: "VX-MISC-04", scriptPolicy: "VX-MISC-03", referrerPolicy: "VX-MISC-03",
	storedAnswer: "VX-INFO-05", storedPublic: "VX-INFO-05",
	cookieScript: "VX-MISC-02", cookieSameSite: "VX-MISC-02", cookieSecure: "VX-MISC-02",
	foreignRead: "VX-CORS-01", foreignWrite: "VX-CORS-01", openRedirect: "VX-REDIR-01",
	extraField: "VX-MASS-01", unlimitedBody: "VX-EXC-02", limitOverrun: "VX-RACE-01",
	keptSession: "VX-AUTH-02", knownAccount: "VX-AUTH-01",
}

// attacksPageText is docs/attacks.md. Files for other programs link to its parts.
func attacksPageText() string {
	// The texts are plain ones, so what Markdown would read as a mark must not be one.
	plain := strings.NewReplacer("<", "\\<", "*", "\\*", "_", "\\_", "[", "\\[", "`", "\\`").Replace
	var b strings.Builder
	b.WriteString(`# The attacks

<!-- Written from attack/catalog.go by: go test ./attack -run TestAttacksPage -update -->

Each attack has an ID that never changes its meaning. This page says what a finding proves, what it does not prove, and
how to repair it. [attacks.json](../attack/attacks.json) has the same for other programs. The ASVS numbers are
those of version 5.0.0.

Where there is a longer text for a report, it is from [Vulnatrix](https://github.com/synt0x-lab/vulnatrix), and free to copy.
`)
	group := ""
	for _, e := range slices.SortedFunc(slices.Values(catalog), func(a, b entry) int { return strings.Compare(a.ID, b.ID) }) {
		if g := middleOf(e.ID); g != group {
			fmt.Fprintf(&b, "\n## %s\n", g)
			group = g
		}
		fmt.Fprintf(&b, "\n### %s\n\n**%s**\n\n", e.ID, plain(strings.ToUpper(e.Title[:1])+e.Title[1:]))
		if e.Retired != "" {
			fmt.Fprintf(&b, "Not tried since %s.\n\n", e.Retired)
		}
		fmt.Fprintf(&b, "%s\n\n- **Repair:** %s\n- **What it does not prove:** %s\n- **Standards:**", plain(e.Proves), plain(e.Repair), plain(e.DoesNotProve))
		for _, c := range e.CWE {
			fmt.Fprintf(&b, " [%s](https://cwe.mitre.org/data/definitions/%s.html),", c, strings.TrimPrefix(c, "CWE-"))
		}
		fmt.Fprintf(&b, " OWASP Top 10 %s", strings.Join(e.OWASP, ", "))
		for i, a := range e.ASVS {
			if i == 0 {
				b.WriteString(", ASVS")
			} else {
				b.WriteString(",")
			}
			b.WriteString(" " + strings.TrimPrefix(a.ID, "v5.0.0-"))
		}
		fmt.Fprintf(&b, "\n- **Since:** %s\n", e.Since)
		if id := longer[e.ID]; id != "" {
			fmt.Fprintf(&b, "- **Longer text:** [%s](https://github.com/synt0x-lab/vulnatrix/blob/main/findings/%s.yaml)\n", id, id)
		}
	}
	return b.String()
}

func TestAttacksPage(t *testing.T) {
	const file = "../docs/attacks.md"
	want := attacksPageText()
	if *update {
		if err := os.WriteFile(file, []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got := readText(t, file); got != want {
		t.Error("docs/attacks.md does not fit the code; run: go test ./attack -run TestAttacksPage -update")
	}
	for _, e := range catalog {
		if strings.Count(want, "\n### "+e.ID+"\n") != 1 || !strings.Contains(want, e.ID) {
			t.Errorf("%s is not on the page once", e.ID)
		}
	}
	for id, text := range longer {
		if attackByID(id) == nil || !regexp.MustCompile(`^VX-[A-Z]+-[0-9]{2}$`).MatchString(text) {
			t.Errorf("%s: %s", id, text)
		}
	}
	for id := range repairs {
		if attackByID(id) == nil {
			t.Errorf("there is no %s to repair", id)
		}
	}
}

// advice has all words with which evidence says how to repair something. The report does not say it twice.
var advice = []string{
	"check Origin too", "so use POST", "http.MaxBytesReader", "refuse every host that is not yours",
	"Refuse when", "Check that the code belongs to this", "replace access.Rule{}", "register it with a method", "refuse it there",
	"Set ReadHeaderTimeout", "Set ReadTimeout", "Set WriteTimeout", "Set IdleTimeout",
	"end the session on the server", "keep a list of ended tokens", "end all sessions of the user", "compare the end of the login with the time",
	"create a new session", "give the same answer to both", "Lock both",
}

// wantRepair fails unless each finding says how to repair it exactly once: in the evidence or in a line of its own.
func wantRepair(t *testing.T, r *report) {
	t.Helper()
	for _, f := range r.findings {
		var b strings.Builder
		f.write(&b)
		said := slices.ContainsFunc(advice, func(words string) bool { return strings.Contains(f.evidence, words) })
		if got, want := strings.Contains(b.String(), "\n  repair:   "), f.verdict == broken && f.exception == nil && !said; got != want {
			t.Errorf("a line with the repair: %t, want %t\n%s", got, want, b.String())
		}
	}
}

// The report says how to repair what is broken. That is no part of the evidence, which exceptions compare.
func TestRepairInTheReport(t *testing.T) {
	line := "\n  repair:   " + repairs[foreignObject] + "\n"
	r := check(everybodyReads().spec(nil))
	if text := r.String(); strings.Count(text, line) != 1 || strings.Count(r.brief()[0], line) != 1 {
		t.Errorf("want %q once in\n%s", line, text)
	}
	for _, e := range catalog {
		var b strings.Builder
		f := proven(e.ID, readDoc)
		f.write(&b)
		if got := strings.Contains(b.String(), "\n  repair:   "+e.Repair+"\n"); !got {
			t.Errorf("%s:\n%s", e.ID, b.String())
		}
		for _, not := range []func(*finding){
			func(f *finding) { f.advised = true },
			func(f *finding) { f.exception = &Exception{Until: "2027-01-31"} },
		} {
			f := proven(e.ID, readDoc)
			not(&f)
			b.Reset()
			if f.write(&b); strings.Contains(b.String(), "repair:") {
				t.Errorf("%s: nobody needs this line:\n%s", e.ID, b.String())
			}
		}
	}
	for _, f := range r.findings {
		if strings.Contains(f.evidence, repairs[f.id]) || slices.ContainsFunc(f.what, func(s string) bool { return strings.Contains(s, repairs[f.id]) }) {
			t.Errorf("the evidence has the repair: %q", f.evidence)
		}
	}
	unclear := finding{verdict: inconclusive, title: "x"}
	var b strings.Builder
	if unclear.write(&b); strings.Contains(b.String(), "repair:") {
		t.Errorf("nothing is known to be broken:\n%s", b.String())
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
		if len(e.CWE) == 0 || len(e.OWASP) == 0 || e.ASVS == nil || e.Skip == nil || e.Proves == "" || e.DoesNotProve == "" || e.Repair == "" ||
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
		wantRepair(t, r)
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
