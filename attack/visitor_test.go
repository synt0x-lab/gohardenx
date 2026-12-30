package attack

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/gohardenx/access"
)

// A visitor without a login who gets in has an ID of their own, whatever else the rule asks for.

const plans, planText = "GET /plans", "secret plan"

// plansFor lets these in, and "" is the visitor.
func plansFor(rule access.Rule, in ...string) Spec {
	s := oneRoute(plans, rule, func(w http.ResponseWriter, r *http.Request) {
		if !slices.Contains(in, who(r)) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = io.WriteString(w, planText)
	})
	s.Requests[plans] = Request{Shows: planText}
	return s
}

const shownDoc, changedDoc = "GET /spaces/{space}/docs/{n}", "PUT /spaces/{space}/docs/{n}"

// docsFor lets the owner in, and these.
func docsFor(rule access.Rule, in ...string) Spec {
	a := newTiny()
	may := func(r *http.Request) bool {
		return who(r) != "" && who(r) == r.PathValue("space") || slices.Contains(in, who(r))
	}
	key := func(r *http.Request) string { return r.PathValue("space") + "/" + r.PathValue("n") }
	handle := func(pattern string, h http.HandlerFunc) {
		a.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if _, ok := a.docs[key(r)]; !ok || !may(r) {
				http.NotFound(w, r)
				return
			}
			h(w, r)
		})
	}
	handle(shownDoc, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, a.docs[key(r)]) })
	handle(changedDoc, func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		a.docs[key(r)] = string(b)
	})
	s := a.spec()
	s.Rules[shownDoc], s.Rules[changedDoc] = rule, rule
	s.Requests[changedDoc] = Request{Body: Body{ContentType: "text/plain", Data: Marker}}
	return s
}

// gotIn lists the findings of a route in the order of the report.
func gotIn(r *report, route string) string {
	var out []string
	for _, f := range r.findings {
		if f.route == route {
			out = append(out, f.id+" "+strings.Join(slices.Sorted(slices.Values(f.actors)), " "))
		}
	}
	return strings.Join(out, "; ")
}

func TestVisitorHasOneID(t *testing.T) {
	admin, owned := access.Roles("admin"), access.Owner("doc")
	for name, tt := range map[string]struct {
		s     Spec
		route string
		want  string
	}{
		"signed in, visitor":             {plansFor(access.SignedIn, "root", "anna", "ben", ""), plans, visitorGetsIn + " anonymous"},
		"a role, visitor":                {plansFor(admin, "root", ""), plans, visitorGetsIn + " anonymous"},
		"a role, somebody else":          {plansFor(admin, "root", "ben"), plans, roleMissing + " ben"},
		"a role, both":                   {plansFor(admin, "root", "anna", "ben", ""), plans, visitorGetsIn + " anonymous; " + roleMissing + " anna ben"},
		"nobody, visitor":                {plansFor(access.Nobody, ""), plans, nobodyMay + " anonymous"},
		"nobody, both":                   {plansFor(access.Nobody, "ben", ""), plans, nobodyMay + " anonymous ben"},
		"an owner, visitor":              {docsFor(owned, ""), shownDoc, visitorGetsIn + " anonymous"},
		"an owner, somebody else":        {docsFor(owned, "ben"), shownDoc, foreignObject + " ben"},
		"an owner, both":                 {docsFor(owned, "ben", ""), shownDoc, visitorGetsIn + " anonymous; " + foreignObject + " ben"},
		"an owner, both write":           {docsFor(owned, "ben", ""), changedDoc, visitorGetsIn + " anonymous; " + foreignObject + " ben"},
		"an owner with a role, both":     {docsFor(owned.WithRole("user"), "root", ""), shownDoc, visitorGetsIn + " anonymous; " + ownerRole + " root"},
		"an owner or a role, visitor":    {docsFor(access.AnyOf(owned, admin), "root", ""), shownDoc, visitorGetsIn + " anonymous"},
		"a role on an object, visitor":   {docsFor(admin.On("doc"), "root", ""), shownDoc, visitorGetsIn + " anonymous; " + ownerRole + " anna ben"},
		"nobody gets in who should not":  {plansFor(admin, "root"), plans, ""},
		"no other user, and not a guest": {docsFor(owned), shownDoc, ""},
	} {
		if got := gotIn(check(tt.s), tt.route); got != tt.want {
			t.Errorf("%s: got %q, want %q", name, got, tt.want)
		}
	}
}

// old is an exception that was right up to v0.6.0.
func old(s Spec, route, finding, evidence string, actors ...string) Spec {
	s.Exceptions = []Exception{{Route: route, Finding: finding, Actors: actors, Evidence: evidence, Reason: "ticket 412", Until: "2027-01-31"}}
	return s
}

const (
	movedTitle = "a visitor without a login has another ID than in this exception"
	notNeeded  = "an exception is not needed"
	seesPlans  = provenByShows
)

// The lines of the report, copied into the Exceptions, make the test green again.
func TestExceptionForVisitor(t *testing.T) {
	onDay(t, "2026-12-30 12:00:00")
	admin, owned := access.Roles("admin"), access.Owner("doc")
	both := func() Spec { return plansFor(admin, "root", "ben", "") }
	for name, tt := range map[string]struct {
		s     func() Spec
		title string
		lines []string
		green bool // with these lines
	}{
		"visitor":       {func() Spec { return old(plansFor(admin, "root", ""), plans, roleMissing, "", Anonymous) }, movedTitle, []string{visitorGetsIn}, true},
		"both":          {func() Spec { return old(both(), plans, roleMissing, "", "ben", Anonymous) }, movedTitle, []string{visitorGetsIn, roleMissing}, true},
		"with evidence": {func() Spec { return old(both(), plans, roleMissing, seesPlans, "ben", Anonymous) }, movedTitle, []string{visitorGetsIn, roleMissing}, true},
		"an owner": {func() Spec {
			return old(docsForReading(owned, "ben", ""), shownDoc, foreignObject, "", "ben", Anonymous)
		}, movedTitle, []string{visitorGetsIn, foreignObject}, true},
		"no Actors":        {func() Spec { return old(both(), plans, roleMissing, "") }, movedTitle, []string{visitorGetsIn, roleMissing}, true},
		"no Actors, guest": {func() Spec { return old(plansFor(admin, "root", ""), plans, roleMissing, "") }, movedTitle, []string{visitorGetsIn}, true},
		// Without Actors, an exception never fitted a finding that has some.
		"no Actors, no visitor": {func() Spec { return old(plansFor(admin, "root", "ben"), plans, roleMissing, "") }, notNeeded, nil, false},
		// Nobody accepted anna.
		"one more": {func() Spec {
			return old(plansFor(admin, "root", "ben", "anna", ""), plans, roleMissing, "", "ben", Anonymous)
		}, movedTitle, []string{visitorGetsIn}, false},
		"one less": {func() Spec { return old(plansFor(admin, "root", ""), plans, roleMissing, "", "ben", Anonymous) }, movedTitle, []string{visitorGetsIn}, true},
		// The visitor is out, or was not meant, or something else was accepted.
		"repaired":       {func() Spec { return old(plansFor(admin, "root"), plans, roleMissing, "", Anonymous) }, notNeeded, nil, false},
		"only the other": {func() Spec { return old(both(), plans, roleMissing, "", "anna") }, notNeeded, nil, false},
		"another way":    {func() Spec { return old(both(), plans, roleMissing, "something else", "ben", Anonymous) }, notNeeded, nil, false},
		"another ID":     {func() Spec { return old(both(), plans, foreignObject, "", "ben", Anonymous) }, notNeeded, nil, false},
		// For this rule, the visitor had the same ID before.
		"another rule": {func() Spec {
			return old(plansFor(access.SignedIn, "root", "anna", "ben", ""), plans, roleMissing, "", Anonymous)
		}, notNeeded, nil, false},
	} {
		r := check(tt.s())
		i := slices.IndexFunc(r.findings, func(f *finding) bool { return f.verdict == inconclusive })
		if i < 0 || r.findings[i].title != tt.title || r.count(inconclusive) != 1 || len(r.accepted) > 0 {
			t.Errorf("%s: want one %q, got:\n%s", name, tt.title, r)
			continue
		}
		s := tt.s()
		s.Exceptions = nil
		var ids []string
		for _, line := range r.findings[i].list {
			e := copied(t, line)
			e.Route, e.Reason, e.Until = r.findings[i].route, "ticket 412", "2027-01-31"
			ids, s.Exceptions = append(ids, e.Finding), append(s.Exceptions, e)
		}
		if !slices.Equal(ids, tt.lines) {
			t.Errorf("%s: lines for %q, want %q", name, ids, tt.lines)
		}
		if len(ids) > 0 && check(s).green() != tt.green {
			t.Errorf("%s: green with the lines: %v, want %v:\n%s", name, !tt.green, tt.green, check(s))
		}
	}

	// The visitor gets in on another route, and not on this one.
	s := plansFor(admin, "root")
	budget := plansFor(admin, "root", "")
	s.Routes, s.Rules["GET /budget"], s.Requests["GET /budget"] = append(slices.Clone(s.Routes), "GET /budget"), admin, Request{Shows: planText}
	s.Target = splitTarget(s, budget, "/budget")
	if r := check(old(s, plans, roleMissing, "", Anonymous)); !strings.Contains(r.String(), notNeeded) || strings.Contains(r.String(), movedTitle) || gotIn(r, "GET /budget") != visitorGetsIn+" anonymous" {
		t.Errorf("another route: got:\n%s", r)
	}

	// Half of the work is done: only the other line is left.
	s = old(both(), plans, roleMissing, "", "ben", Anonymous)
	s.Exceptions = append(s.Exceptions, Exception{Route: plans, Finding: visitorGetsIn, Actors: []string{Anonymous}, Reason: "x", Until: "2027-01-31"})
	r := check(s)
	if text := r.String(); !strings.Contains(text, movedTitle) || !strings.Contains(text, "\n\tFinding: \"GHX-ACCESS-02\", Actors: []string{\"ben\"},\n") || strings.Contains(text, "\tFinding: \"GHX-ACCESS-01\"") {
		t.Errorf("want one line, got:\n%s", text)
	}
}

// splitTarget sends the requests for a path to /plans of another application.
func splitTarget(s, other Spec, path string) Target {
	t := s.Target
	t.do = func(r *http.Request) exchange {
		if r.URL.Path != path {
			return s.Target.do(r)
		}
		r = r.Clone(r.Context())
		r.URL.Path = "/plans"
		return other.Target.do(r)
	}
	return t
}

// docsForReading has no write.
func docsForReading(rule access.Rule, in ...string) Spec {
	s := docsFor(rule, in...)
	delete(s.Rules, changedDoc)
	delete(s.Requests, changedDoc)
	s.Routes = slices.DeleteFunc(slices.Clone(s.Routes), func(p string) bool { return p == changedDoc })
	return s
}

// A route that writes needs Evidence too, and the line has it.
func TestExceptionForVisitorWhoWrites(t *testing.T) {
	onDay(t, "2026-12-30 12:00:00")
	const evidence = "the object was changed or gone when its owner read it back"
	for name, before := range map[string]string{"with evidence": evidence, "without": ""} {
		spec := func() Spec {
			s := docsFor(access.Owner("doc"), "ben", "")
			s.Rules[shownDoc] = access.Public.On("doc")
			return s
		}
		r := check(old(spec(), changedDoc, foreignObject, before, "ben", Anonymous))
		s, i := spec(), slices.IndexFunc(r.findings, func(f *finding) bool { return f.title == movedTitle })
		if i < 0 {
			t.Fatalf("%s: got:\n%s", name, r)
		}
		for _, line := range r.findings[i].list {
			e := copied(t, line)
			e.Route, e.Reason, e.Until = changedDoc, "ticket 412", "2027-01-31"
			if s.Exceptions = append(s.Exceptions, e); e.Evidence != evidence {
				t.Errorf("%s: the line has another evidence: %s", name, line)
			}
		}
		if r := check(s); !r.green() || len(r.accepted) != 2 {
			t.Errorf("%s: want green, got:\n%s", name, r)
		}
	}
}

// copied reads a line that somebody would copy into an Exception.
func copied(t *testing.T, line string) (e Exception) {
	t.Helper()
	first, evidence, some := strings.Cut(line, " Evidence: ")
	var actors string
	if _, err := fmt.Sscanf(first, "Finding: %q, Actors: []string{%s", &e.Finding, new(string)); err != nil {
		t.Fatalf("%q: %v", line, err)
	}
	_, actors, _ = strings.Cut(first, "[]string{")
	for name := range strings.SplitSeq(strings.TrimSuffix(actors, "},"), ", ") {
		e.Actors = append(e.Actors, strings.Trim(name, `"`))
	}
	if some {
		if _, err := fmt.Sscanf(evidence, "%q,", &e.Evidence); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
	}
	return e
}

// oldBaseline is a file of v0.6.0. It knows every attack.
func oldBaseline(t *testing.T, entries ...baselineEntry) {
	t.Helper()
	writeText(t, baseFile, baseline{baselineAbout, 1, "2026-12-25", "2027-12-25", without(activeAttacks(), Spec{}.notTried()), entries}.String())
}

// A file from before the change accepts the same as then, and nothing else.
func TestBaselineForVisitor(t *testing.T) {
	inFolder(t)
	onDay(t, "2026-12-30 12:00:00")
	admin, all := access.Roles("admin"), []string{"root", "ben", ""}
	two := func(rule access.Rule, in, other []string) Spec {
		s := plansFor(rule, in...)
		const second = "GET /budget"
		s.Target = splitTarget(s, plansFor(admin, other...), "/budget")
		s.Routes = append(slices.Clone(s.Routes), second)
		s.Rules[second], s.Requests[second], s.Baseline = admin, Request{Shows: planText}, baseFile
		return s
	}
	was := baselineEntry{Finding: roleMissing, Route: plans, Actors: []string{Anonymous, "ben"}}
	for name, tt := range map[string]struct {
		entries []baselineEntry
		s       func() Spec
		green   bool
		want    string // broken
	}{
		"as before":          {[]baselineEntry{was}, func() Spec { return two(admin, all, []string{"root"}) }, true, ""},
		"another route":      {[]baselineEntry{was}, func() Spec { return two(admin, all, []string{"root", ""}) }, false, "BROKEN  GHX-ACCESS-01  GET /budget"},
		"another rule":       {[]baselineEntry{was}, func() Spec { return two(access.SignedIn, append(all, "anna"), []string{"root"}) }, false, "BROKEN  GHX-ACCESS-01  GET /plans"},
		"no visitor in it":   {[]baselineEntry{{Finding: roleMissing, Route: plans, Actors: []string{"ben"}}}, func() Spec { return two(admin, all, []string{"root"}) }, false, "BROKEN  GHX-ACCESS-01  GET /plans"},
		"another ID":         {[]baselineEntry{{Finding: foreignObject, Route: plans, Actors: []string{Anonymous}}}, func() Spec { return two(admin, []string{"root", ""}, []string{"root"}) }, false, "BROKEN  GHX-ACCESS-01  GET /plans"},
		"one more":           {[]baselineEntry{was}, func() Spec { return two(admin, append(all, "anna"), []string{"root"}) }, false, "BROKEN  GHX-ACCESS-02  GET /plans"},
		"only the visitor":   {[]baselineEntry{{Finding: roleMissing, Route: plans, Actors: []string{Anonymous}}}, func() Spec { return two(admin, []string{"root", ""}, []string{"root"}) }, true, ""},
		"the visitor is out": {[]baselineEntry{was}, func() Spec { return two(admin, []string{"root", "ben"}, []string{"root"}) }, false, ""},
		"the other is out":   {[]baselineEntry{was}, func() Spec { return two(admin, []string{"root", ""}, []string{"root"}) }, false, ""},
	} {
		oldBaseline(t, tt.entries...)
		before := readText(t, baseFile)
		r := runFiles(t, tt.s(), "")
		if r.green() != tt.green || (r.count(broken) > 0) != (tt.want != "") || !strings.Contains(r.String(), tt.want) {
			t.Errorf("%s: want green: %v, and %q, got:\n%s", name, tt.green, tt.want, r)
		}
		if readText(t, baseFile) != before {
			t.Errorf("%s: a normal run changed the file", name)
		}
		// An update accepts no more than that, and a second one writes the same.
		if r := runFiles(t, tt.s(), baselineKind); !strings.Contains(r.String(), tt.want) || (r.count(broken) > 0) != (tt.want != "") {
			t.Errorf("%s: after an update, want %q, got:\n%s", name, tt.want, r)
		}
		once := readText(t, baseFile)
		runFiles(t, tt.s(), baselineKind)
		if twice := readText(t, baseFile); twice != once {
			t.Errorf("%s: another file after the second update:\n%s\nand before:\n%s", name, twice, once)
		}
		if r := runFiles(t, tt.s(), ""); r.green() != (tt.want == "") {
			t.Errorf("%s: with the new file, got:\n%s", name, r)
		}
		if tt.green && (!strings.Contains(once, `{"finding": "GHX-ACCESS-01", "route": "GET /plans", "actors": ["anonymous"]}`) || strings.Count(once, Anonymous) != 1) {
			t.Errorf("%s: got the file:\n%s", name, once)
		}
	}
}

// The report names the entries as they are in the file, if the visitor in them is not about this.
func TestBaselineForVisitorElsewhere(t *testing.T) {
	inFolder(t)
	onDay(t, "2026-12-30 12:00:00")
	admin := access.Roles("admin")
	const line = "\t! GHX-ACCESS-02  GET /plans (anonymous, ben) -> ben\n"
	spec := func(budget []string, in ...string) Spec {
		s := plansFor(admin, append(in, "root", "ben")...)
		s.Routes, s.Rules["GET /budget"], s.Requests["GET /budget"] = append(slices.Clone(s.Routes), "GET /budget"), admin, Request{Shows: planText}
		s.Target, s.Baseline = splitTarget(s, plansFor(admin, budget...), "/budget"), baseFile
		return s
	}
	was := baselineEntry{Finding: roleMissing, Route: plans, Actors: []string{Anonymous, "ben"}}
	oldBaseline(t, was)
	wantRed(t, runFiles(t, spec([]string{"root", ""}), ""), line, "BROKEN  GHX-ACCESS-01  GET /budget")

	// An exception accepts the visitor already.
	s := spec([]string{"root"}, "")
	s.Exceptions = []Exception{{Route: plans, Finding: visitorGetsIn, Actors: []string{Anonymous}, Reason: "x", Until: "2027-01-31"}}
	wantRed(t, runFiles(t, s, ""), line, "1 accepted by an exception")
	s.Exceptions[0].Until = "2026-12-01" // and then no more: the file does not take its place
	wantRed(t, runFiles(t, s, ""), line, "BROKEN  GHX-ACCESS-01  GET /plans", "expired:")
}

// If the visitor only saw the object then and changes it now, that is news.
func TestBaselineForVisitorWhoWrites(t *testing.T) {
	inFolder(t)
	onDay(t, "2026-12-30 12:00:00")
	spec := func() Spec {
		s := docsFor(access.Owner("doc"), "ben", "")
		s.Rules[shownDoc], s.Baseline = access.Public.On("doc"), baseFile
		return s
	}
	for what, green := range map[string]bool{changesIt: true, showsIt: false} {
		oldBaseline(t, baselineEntry{foreignObject, changedDoc, []string{Anonymous, "ben"}, []string{what}})
		if r := runFiles(t, spec(), ""); r.green() != green || !green && gotIn(r, changedDoc) != visitorGetsIn+" anonymous; "+foreignObject+" ben" {
			t.Errorf("%s: want green: %v, got:\n%s", what, green, r)
		}
	}
}

// Prove knows what an old file accepts, so it does not take that for the loss of a defence.
func TestOldBaselineInProofs(t *testing.T) {
	inFolder(t)
	onDay(t, "2026-12-30 12:00:00")
	oldBaseline(t, baselineEntry{Finding: roleMissing, Route: plans, Actors: []string{Anonymous}})
	s := plansFor(access.Roles("admin"), "root", "")
	s.Baseline = baseFile
	full := runFiles(t, s, "")
	weak := check(plansFor(access.Roles("admin"), "root", ""))
	weak.baseline = full.baseline
	if got := weak.proofs(full); len(got) > 0 {
		t.Errorf("a finding that the file accepts is taken for a proof: %q", got)
	}
}

// The snapshot has the ID too. It says why that is another one now, and only if that is the reason.
func TestSnapshotForVisitor(t *testing.T) {
	inFolder(t)
	onDay(t, "2026-12-30 12:00:00")
	const why, line = "accepted: GHX-ACCESS-01 is here only because of the new version: since v0.7.0", "\t+ accepted: GHX-ACCESS-01\n"
	spec := func(rule access.Rule, finding string, in ...string) Spec {
		s := plansFor(rule, append(in, "root", "")...)
		s.Snapshot = snapFile
		s.Exceptions = []Exception{{Route: plans, Finding: visitorGetsIn, Actors: []string{Anonymous}, Reason: "x", Until: "2027-01-31"}}
		if finding != "" {
			s.Exceptions = append(s.Exceptions, Exception{Route: plans, Finding: finding, Actors: in, Reason: "x", Until: "2027-01-31"})
		}
		return s
	}
	write := func(s Spec, change ...string) {
		t.Helper()
		wantRed(t, runFiles(t, s, snapshotKind), "the snapshot was written")
		text := readText(t, snapFile)
		if now := strings.NewReplacer(change...).Replace(text); now == text {
			t.Fatalf("nothing to replace in:\n%s", text)
		} else {
			writeText(t, snapFile, now)
		}
	}
	admin := access.Roles("admin")
	both := func() Spec { return spec(admin, roleMissing, "ben") }
	alone := func() Spec { return spec(admin, "") }

	write(both(), `"accepted": ["GHX-ACCESS-01", "GHX-ACCESS-02"]`, `"accepted": ["GHX-ACCESS-02"]`)
	r := runFiles(t, both(), "")
	wantRed(t, r, "GET /plans: the permissions differ from the snapshot", updateSnapshot, why, line)
	if r.count(inconclusive) != 1 || strings.Contains(r.String(), "\t- ") {
		t.Errorf("want one line, got:\n%s", r)
	}
	wantRed(t, runFiles(t, both(), snapshotKind), "the snapshot was written")
	wantGreenFiles(t, runFiles(t, both(), ""))

	write(alone(), `"accepted": ["GHX-ACCESS-01"]`, `"accepted": ["GHX-ACCESS-02"]`)
	wantRed(t, runFiles(t, alone(), ""), why, line, "\t- accepted: GHX-ACCESS-02\n")

	// Another route differs for another reason.
	more := alone()
	more.Rules["GET /x"], more.Routes = access.SignedIn, append(slices.Clone(more.Routes), "GET /x")
	more.Target = splitTarget(more, plansFor(access.SignedIn, "root", "anna", "ben"), "/x")
	r = runFiles(t, more, "")
	if wantRed(t, r, why, "GET /x: the snapshot does not have this route"); strings.Count(r.String(), "new version") != 1 {
		t.Errorf("the version is the reason for one route only:\n%s", r)
	}

	// It was not accepted before, or the visitor had this ID then too.
	write(alone(), `"accepted": ["GHX-ACCESS-01"], `, "")
	if r := runFiles(t, alone(), ""); r.green() || strings.Contains(r.String(), "new version") || !strings.Contains(r.String(), line) {
		t.Errorf("this is not because of the version:\n%s", r)
	}
	everybody := func() Spec { return spec(access.SignedIn, "", "anna", "ben") }
	write(everybody(), `"accepted": ["GHX-ACCESS-01"]`, `"accepted": ["GHX-ACCESS-02"]`)
	if r := runFiles(t, everybody(), ""); r.green() || strings.Contains(r.String(), "new version") {
		t.Errorf("this is not because of the version:\n%s", r)
	}
}

// Shows on the page of a refusal.

const anyNote = "\n  note:     "
const noteLine = anyNote + "403 is the status of an error. The page of a refusal may have the text in Shows too"

// sending has a page that refuses requests from other sites, and has a menu everywhere.
func sending(shows string, sends bool, status int) Spec {
	a, s := editor("POST")
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.Header.Get("Sec-Fetch-Site") != "same-origin" {
			if sends { // too late
				r.Header.Set("Content-Type", "text/plain")
				a.ServeHTTP(httptest.NewRecorder(), r)
			}
			w.WriteHeader(status)
			_, _ = io.WriteString(w, "<nav>Transfers</nav> Refused")
			return
		}
		out := httptest.NewRecorder()
		a.ServeHTTP(out, r)
		w.WriteHeader(out.Code)
		_, _ = w.Write(out.Body.Bytes())
		if r.Method == http.MethodPost && out.Code < 400 {
			_, _ = io.WriteString(w, "<nav>Transfers</nav> Saved")
		}
	})
	q := s.Requests["POST /docs/{n}"]
	q.Shows = shows
	s.Requests["POST /docs/{n}"] = q
	return withLogin(s, h, "cookie")
}

func TestShowsOnARefusal(t *testing.T) {
	for name, tt := range map[string]struct {
		s     Spec
		found string
		note  bool
	}{
		"the menu":              {sending("Transfers", false, 403), crossSiteWrite, true},
		"only a success has it": {sending("Saved", false, 403), "", false},
		// Something was changed all the same. That is sure, whatever the status says.
		"changed, with the menu": {sending("Transfers", true, 403), crossSiteWrite, false},
		"changed, without":       {sending("Saved", true, 403), crossSiteWrite, false},
		"no error":               {sending("Transfers", false, 200), crossSiteWrite, false},
	} {
		r := check(tt.s)
		if idsOf(r) != tt.found || strings.Contains(r.String(), noteLine) != tt.note || strings.Contains(r.String(), anyNote) != tt.note {
			t.Errorf("%s: want %q, with a note: %v, got:\n%s", name, tt.found, tt.note, r)
		}
	}

	// The same for the other attacks that look for this text.
	menu := func(rule access.Rule, status int, in ...string) Spec {
		s := oneRoute(plans, rule, func(w http.ResponseWriter, r *http.Request) {
			if !slices.Contains(in, who(r)) {
				w.WriteHeader(status)
			}
			_, _ = io.WriteString(w, "<nav>"+planText+"</nav>")
		})
		s.Requests[plans] = Request{Shows: planText}
		return s
	}
	for want, r := range map[string]*report{
		visitorGetsIn + " anonymous":                                       check(menu(access.SignedIn, 403, "root", "anna", "ben")),
		visitorGetsIn + " anonymous; " + roleMissing + " anna ben":         check(menu(access.Roles("admin"), 403, "root")),
		nobodyMay + " anna anonymous ben root":                             check(menu(access.Nobody, 403)),
		visitorGetsIn + " anonymous; " + roleMissing + " anna ben without": check(menu(access.Roles("admin"), 200, "root")),
	} {
		ids, without := strings.CutSuffix(want, " without")
		if notes := strings.Count(r.String(), anyNote); gotIn(r, plans) != ids || notes != map[bool]int{true: 0, false: len(r.findings)}[without] {
			t.Errorf("want %q, got:\n%s", want, r)
		}
	}
}

// The note is no evidence: an exception that somebody has still fits.
func TestNoteIsNoEvidence(t *testing.T) {
	onDay(t, "2026-12-30 12:00:00")
	s := sending("Transfers", false, 403)
	f := check(s).findings[0]
	if strings.Contains(f.evidence, "403") {
		t.Errorf("the evidence has the status: %s", f.evidence)
	}
	s.Exceptions = []Exception{{Route: f.route, Finding: f.id, Actors: f.actors, Evidence: f.evidence, Reason: "x", Until: "2027-01-31"}}
	if r := check(s); !r.green() || len(r.accepted) != 1 {
		t.Errorf("want green, got:\n%s", r)
	}
	if text := strings.Join(check(sending("Transfers", false, 403)).brief(), ""); !strings.Contains(text, noteLine) {
		t.Errorf("the summary lacks the note:\n%s", text)
	}
}

// A code of a secret link, with an error page that has the text too.
func TestShowsOnARefusedCode(t *testing.T) {
	a := newLinkApp("query")
	s := a.spec()
	do := s.Target.do
	s.Target.do = func(r *http.Request) exchange {
		out := do(r)
		if r.URL.Path != "/me" && out.status >= 400 {
			out.status = 403
		}
		out.body += "<nav>Drafts</nav>"
		return out
	}
	for route, q := range s.Requests {
		q.Shows = "Drafts"
		s.Requests[route] = q
	}
	r := check(s)
	if i := slices.IndexFunc(r.findings, func(f *finding) bool { return f.id == withoutRightCode }); i < 0 || !strings.Contains(r.String(), noteLine) {
		t.Errorf("want a finding with a note, got:\n%s", r)
	}
}

// The marker of an object is on no page of a refusal, and the code of another object is a wrong one too.
func TestNoteForCodes(t *testing.T) {
	p, _ := parsePattern("GET /drafts/{id}")
	for how, note := range map[string]bool{provenByShows: true, "the response contained the unique marker of the object": false} {
		for _, code := range []wrongCode{otherCode, shortCode} {
			l := &linkRun{r: &runner{report: &report{}}, pl: plan{pattern: p, link: &linked{object: "draft"}}}
			at := &l.found
			if code == otherCode {
				at = &l.foreign
			}
			at.opened(cell{name: Anonymous, code: code}, p, outcome{exchange: exchange{status: 403}}, how)
			l.report()
			if text := l.r.report.String(); len(l.r.report.findings) != 1 || strings.Contains(text, noteLine) != note {
				t.Errorf("%s, %s: want a note: %v, got:\n%s", code, how, note, text)
			}
		}
	}
}

// Objects that only a list shows, such as tokens.

func tokens(leaks bool, read string, rule access.Rule, actors int) Spec {
	type token struct{ owner, name string }
	var all []token
	a := newTiny()
	a.HandleFunc("GET /tokens", a.in(func(w http.ResponseWriter, r *http.Request) {
		for i, k := range all {
			if leaks || k.owner == who(r) {
				_, _ = fmt.Fprintf(w, "%d %s\n", i, k.name)
			}
		}
	}))
	a.HandleFunc("GET /tokens/{id}", a.in(func(w http.ResponseWriter, r *http.Request) {
		for i, k := range all {
			if fmt.Sprint(i) == r.PathValue("id") {
				_, _ = io.WriteString(w, k.name)
				return
			}
		}
		http.NotFound(w, r)
	}))
	s := a.spec()
	s.Actors = s.Actors[:actors]
	s.Rules["GET /tokens"], s.Rules["GET /tokens/{id}"] = rule, access.SignedIn.On("token")
	s.Objects = map[string]Object{"token": {Read: read, Missing: Params{"id": "99999"}, New: func(owner, marker string) (Params, error) {
		all = append(all, token{owner, marker})
		return Params{"id": fmt.Sprint(len(all) - 1)}, nil
	}}}
	return s
}

func TestObjectOnlyInAList(t *testing.T) {
	const list = "GET /tokens"
	line := []string{"token: " + list}
	for name, tt := range map[string]struct {
		s               Spec
		found           string
		noRead, listAll []string
	}{
		"right, the owner":          {tokens(false, list, access.Owner("token"), 2), "", nil, nil},
		"leaks, the owner":          {tokens(true, list, access.Owner("token"), 2), foreignObject + "," + leakingList, nil, nil},
		"leaks, no Read":            {tokens(true, "", access.SignedIn, 2), "", []string{"token"}, nil},
		"leaks, everybody may":      {tokens(true, list, access.SignedIn, 2), "", nil, line},
		"leaks, every role may":     {tokens(true, list, access.Roles("user"), 2), "", nil, line},
		"leaks, one role may":       {tokens(true, list, access.AnyOf(access.Owner("token"), access.Roles("admin")), 3), foreignObject + "," + leakingList, nil, nil},
		"Read has an ID":            {tokens(false, "GET /tokens/{id}", access.SignedIn, 2), "", nil, nil},
		"only an administrator may": {tokens(false, list, access.Roles("admin"), 3), ownerRole, nil, nil},
	} {
		r := check(tt.s)
		if tt.found == ownerRole { // this one is about the rule, and not about the list
			r.findings = slices.DeleteFunc(r.findings, func(f *finding) bool { return f.id == ownerRole || f.id == roleMissing })
			tt.found = ""
		}
		var ids []string
		for _, f := range r.findings {
			ids = append(ids, f.id)
		}
		if strings.Join(ids, ",") != tt.found || !slices.Equal(r.listNoRead, tt.noRead) || !slices.Equal(r.listForAll, tt.listAll) {
			t.Errorf("%s: want %q, %q and %q, got %q and %q:\n%s", name, tt.found, tt.noRead, tt.listAll, r.listNoRead, r.listForAll, r)
		}
		if text := r.String(); strings.Contains(text, "they have no Read. If only a list shows") != (tt.noRead != nil) || strings.Contains(text, "Read is a page without an ID") != (tt.listAll != nil) {
			t.Errorf("%s: the report lacks a line, or has one too many:\n%s", name, text)
		}
	}

	// An ID in the query is one too.
	s := tokens(false, list, access.SignedIn, 2)
	s.Requests[list] = Request{Query: map[string]string{"id": "{id}"}}
	if r := check(s); len(r.listForAll) > 0 {
		t.Errorf("Read has an ID in the query:\n%s", r)
	}
	s.Requests[list] = Request{Query: map[string]string{"sort": "{by}"}, Params: Params{"by": "name"}}
	if r := check(s); !slices.Equal(r.listForAll, line) {
		t.Errorf("what Params fills is no ID:\n%s", r)
	}
}

// limited is an application on a server. Without "time", it has other limits, and without "sign-in",
// everybody opens the page.
func limited(t *testing.T, off string) Spec {
	a := newTiny()
	h := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if off == "sign-in" && r.URL.Path == "/plans" {
			r.Header.Set("X-User", "root")
		}
		a.ServeHTTP(w, r)
	}), ReadTimeout: time.Minute, WriteTimeout: time.Minute, IdleTimeout: time.Minute}
	a.HandleFunc(plans, a.in(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, planText) }))
	switch off {
	case "", "sign-in", "nothing":
	case "time":
		h.ReadTimeout, h.WriteTimeout, h.IdleTimeout = 0, 0, 0
	case "one limit":
		h.IdleTimeout = 0
	default:
		t.Fatalf("unknown defence %q", off)
	}
	s := a.spec()
	s.Target, s.Requests[plans], s.Rules[plans] = Server(h), Request{Shows: planText}, access.SignedIn
	return s
}

func proofOfTime(defence string) func(*testing.T) {
	return func(t *testing.T) {
		ProveRoutes(t, limited, Proof{Defence: defence, Routes: []string{plans}}, Proof{Unproven: "not what this is about", Routes: []string{"GET /me"}})
	}
}

func init() {
	const why = "The time limits of the server are others here, and ProveRoutes tries no slow clients"
	proofCases["time"] = proofRun{proofOfTime("time"), false, []string{"UNGUARDED  time:", "on:  " + plans, why, "Name this defence in Prove."}, []string{"\nGUARDED"}}
	proofCases["one limit"] = proofRun{proofOfTime("one limit"), false, []string{"UNGUARDED  one limit:", why}, []string{"\nGUARDED"}}
	proofCases["the same limits"] = proofRun{proofOfTime("nothing"), false, []string{"UNGUARDED  nothing:"}, []string{"\nGUARDED", "time limits"}}
	proofCases["another defence of a server"] = proofRun{proofOfTime("sign-in"), true, []string{"GUARDED  sign-in:", visitorGetsIn}, []string{"UNGUARDED", "time limits"}}
	proofCases["time, with Prove"] = proofRun{func(t *testing.T) { Prove(t, limited, "time") }, true, []string{"GUARDED  time:", slowBody}, []string{"UNGUARDED", "ProveRoutes tries no slow"}}
}
