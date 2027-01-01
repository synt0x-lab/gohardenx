package attack

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/synt0x-lab/gohardenx/access"
)

var sarifCase = flag.String("sarif-case", "", "run one case of TestSarifCase, some of which are meant to fail")

// unjudged is an application with a hole in which something cannot be judged, too.
func unjudged() Spec {
	s := everybodyReads().spec(nil)
	s.Rules["GET /nowhere"] = access.SignedIn
	s.Routes = append(s.Routes, "GET /nowhere") // it answers 404 to everybody
	return s
}

func proofSpec(t *testing.T, off string) Spec {
	switch off {
	case "":
		return newProofApp().spec(nil)
	case "owner":
		return everybodyReads().spec(nil)
	}
	t.Fatalf("unknown: %q", off)
	return Spec{}
}

var sarifCases = map[string]func(t *testing.T){
	"green":        func(t *testing.T) { Run(t, newProofApp().spec(nil)) },
	"hole":         func(t *testing.T) { Run(t, everybodyReads().spec(nil)) },
	"smaller hole": func(t *testing.T) { a := adminsRead(); Run(t, a.spec(nil)) },
	"unjudged":     func(t *testing.T) { Run(t, unjudged()) },
	"no rule": func(t *testing.T) {
		s := everybodyReads().spec(nil)
		delete(s.Rules, adminNow)
		delete(s.Rules, writeDoc)
		Run(t, s)
	},
	"nothing tried": func(t *testing.T) { Run(t, Spec{}) },
	"header":        func(t *testing.T) { a := newProofApp(); a.sniff = ""; Run(t, a.spec(nil)) },
	"accepted": func(t *testing.T) {
		onDay(t, "2027-01-01 12:00:00")
		s := withHole()
		s.Exceptions = []Exception{accepted()}
		Run(t, s)
	},
	"expired": func(t *testing.T) {
		onDay(t, "2027-03-01 12:00:00")
		s := withHole()
		s.Exceptions = []Exception{accepted()}
		Run(t, s)
	},
	"accepted unjudged": func(t *testing.T) {
		onDay(t, "2027-01-01 12:00:00")
		s := unjudged()
		r := check(s)
		at := slices.IndexFunc(r.findings, func(f *finding) bool { return f.route == "GET /nowhere" })
		f, hole := r.findings[at], r.findings[slices.IndexFunc(r.findings, func(f *finding) bool { return f.verdict == broken })]
		for _, g := range []*finding{f, hole} {
			id := g.id
			if id == "" {
				id = g.title
			}
			s.Exceptions = append(s.Exceptions, Exception{Route: g.route, ID: id, Actors: g.actors, Evidence: g.evidence, Reason: "later", Until: "2027-01-31"})
		}
		Run(t, s)
	},
	"baseline": func(t *testing.T) {
		t.Chdir(t.TempDir())
		r := check(everybodyReads().spec(nil))
		text := baseline{baselineAbout, fileSchema, today().UTC().Format("2006-01-02"), today().UTC().Format("2006-01-02"), without(activeAttacks(), r.notTried), []baselineEntry{entryOf(r.findings[0])}}.String()
		writeText(t, "testdata/old.json", text)
		s := everybodyReads().spec(nil)
		s.Baseline = "testdata/old.json"
		Run(t, s)
	},
	"two runs": func(t *testing.T) { Run(t, everybodyReads().spec(nil)); Run(t, newProofApp().spec(nil)) },
	"run and prove": func(t *testing.T) {
		Run(t, newProofApp().spec(nil))
		Prove(t, proofSpec, "owner")
	},
	"prove": func(t *testing.T) { Prove(t, proofSpec, "owner") },
	"prove at once": func(t *testing.T) {
		Prove(t, func(t *testing.T, off string) Spec { t.Parallel(); return proofSpec(t, off) }, "owner")
	},
	"prove a hole": func(t *testing.T) {
		Prove(t, func(*testing.T, string) Spec { return everybodyReads().spec(nil) }, "owner")
	},
	"prove nothing": func(t *testing.T) {
		Prove(t, func(*testing.T, string) Spec { return newProofApp().spec(nil) }, "owner")
	},
	"prove routes": func(t *testing.T) {
		ProveRoutes(t, proofSpec, Proof{Defence: "owner", Routes: []string{readDoc}}, Proof{Unproven: "not here", Routes: []string{writeDoc, adminNow, "GET /me"}})
	},
	"not the real one": func(t *testing.T) {
		tr := &Trace{}
		tr.Ran("owner")
		Run(t, everybodyReads().spec(tr))
	},
	"prove what is not the real one": func(t *testing.T) {
		Prove(t, func(t *testing.T, off string) Spec {
			s := proofSpec(t, off)
			s.Trace = &Trace{}
			s.Trace.Ran("owner")
			return s
		}, "owner")
	},
	"prove a hole in what is not the real one": func(t *testing.T) {
		Prove(t, func(*testing.T, string) Spec {
			tr := &Trace{}
			tr.Ran("owner")
			return everybodyReads().spec(tr)
		}, "owner")
	},
	"stopped": func(t *testing.T) {
		s := everybodyReads().spec(nil)
		s.Actors[0].Login = func() (Auth, error) { t.FailNow(); return nil, nil }
		Run(t, s)
	},
	"skipped": func(t *testing.T) {
		s := everybodyReads().spec(nil)
		s.Actors[0].Login = func() (Auth, error) { t.SkipNow(); return nil, nil }
		Run(t, s)
	},
	"killed": func(t *testing.T) {
		s := everybodyReads().spec(nil)
		s.Target = Handler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { os.Exit(3) }))
		Run(t, s)
	},
	"build stopped": func(t *testing.T) {
		Prove(t, func(t *testing.T, _ string) Spec { t.FailNow(); return Spec{} }, "owner")
	},
	"build panicked": func(t *testing.T) { Prove(t, func(*testing.T, string) Spec { panic("x") }, "owner") },
	"parts": func(t *testing.T) {
		for _, name := range []string{"a", "A", "a/b", "a_b", "../../../up", "..", "/etc/x", "C:\\x", strings.Repeat("long", 200), strings.Repeat("long", 200) + "!", "con", "é\u202e\n", "x.partial", "*?<>|\""} {
			t.Run(name, func(t *testing.T) { Run(t, everybodyReads().spec(nil)) })
		}
	},
	"caught with the name of a test": func(*testing.T) { Run(namedCatcher{&catcher{}}, everybodyReads().spec(nil)) },
	"caught without a test":          func(t *testing.T) { runCaught(t, &catcher{}); runCaught(t, &catcher{}) },
}

// namedCatcher has the name of a real test, and no Cleanup.
type namedCatcher struct{ *catcher }

func (namedCatcher) Name() string { return "TestSarifCase" }

func TestSarifCase(t *testing.T) {
	if *sarifCase == "" {
		t.Skip("TestSarif runs the cases")
	}
	sarifCases[*sarifCase](t)
}

func runSarif(t *testing.T, name, folder string, args ...string) (out string, green bool) {
	t.Helper()
	cmd := exec.Command(os.Args[0], append([]string{"-test.run=^TestSarifCase$", "-test.v", "-sarif-case=" + name}, args...)...) // #nosec G204
	cmd.Env = append(os.Environ(), sarifVar+"="+folder, "GITHUB_ACTIONS=")
	b, err := cmd.CombinedOutput()
	if exit := new(exec.ExitError); err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "=== RUN   TestSarifCase") {
		t.Fatalf("the case did not run:\n%s", b)
	}
	return string(b), err == nil
}

// sarifIn reads all files in the folder, by name, and checks what SARIF and its readers ask for.
func sarifIn(t *testing.T, folder string) map[string]sarifRun {
	t.Helper()
	out := map[string]sarifRun{}
	for name, text := range filesIn(t, folder) {
		var log sarifLog
		d := json.NewDecoder(strings.NewReader(text))
		d.DisallowUnknownFields()
		if err := d.Decode(&log); err != nil || log.Version != "2.1.0" || log.Schema != sarifSchema || len(log.Runs) != 1 || !strings.HasSuffix(name, wholeEnd) {
			t.Fatalf("%s: %v\n%s", name, err, text)
		}
		run := log.Runs[0]
		if run.Results == nil || run.Tool.Driver.Rules == nil || !strings.HasPrefix(run.Tool.Driver.Name, "GoHardenX ") || len(run.Tool.Driver.Name) > mostInTool {
			t.Errorf("%s: %+v", name, run)
		}
		prints := map[string]bool{}
		for _, res := range run.Results {
			rule := run.Tool.Driver.Rules[res.RuleIndex]
			print := res.Prints["gohardenx/v1"]
			if rule.ID != res.RuleID || rule.Short.Text == "" || rule.Full.Text == "" || rule.Help.Text == "" || rule.HelpURI != attacksPage+"#"+strings.ToLower(rule.ID) ||
				len(print) != 64 || prints[print] || len(res.Prints) != 2 || res.Prints["primaryLocationLineHash"] != print || len(res.Locations) != 1 || res.Message.Text == "" || rule.Default.Level != res.Level {
				t.Errorf("%s: %+v of %+v", name, res, rule)
			}
			prints[print] = true
			at := res.Locations[0].Physical
			if at.Artifact.URI != "attack/sarif_test.go" || at.Region.Line < 20 {
				t.Errorf("%s: at %+v", name, at)
			}
		}
		out[name] = run
	}
	return out
}

// resultsOf lists the results, each with its level, route and how it is accepted.
func resultsOf(run sarifRun) []string {
	var out []string
	for _, res := range run.Results {
		text := res.Level + " " + res.RuleID
		for _, l := range res.Locations[0].Logical {
			text += " " + l.Name
		}
		for _, s := range res.Suppressions {
			text += " " + s.Kind + " " + s.Status + ": " + s.Why
		}
		out = append(out, text)
	}
	return out
}

func TestSarif(t *testing.T) {
	const hole = "error GHX-ACCESS-04 " + readDoc
	day := today().UTC().Format("2006-01-02")
	for name, tt := range map[string]struct {
		green   bool
		partial bool
		want    []string // of the only file
		none    bool     // there is no file
	}{
		"green":                          {green: true},
		"hole":                           {want: []string{hole}},
		"header":                         {want: []string{"warning GHX-HEADER-01 " + readDoc}},
		"unjudged":                       {partial: true, want: []string{hole}},
		"nothing tried":                  {partial: true},
		"no rule":                        {partial: true, want: []string{"warning GHX-RULE-01 " + writeDoc, "warning GHX-RULE-01 " + adminNow, hole}},
		"accepted":                       {green: true, want: []string{"error " + openID + " " + openPage + " external accepted: ticket 412: old client (until 2027-01-31)"}},
		"expired":                        {want: []string{"error " + openID + " " + openPage}},
		"accepted unjudged":              {green: true, partial: true, want: []string{hole + " external accepted: later (until 2027-01-31)"}},
		"baseline":                       {green: true, want: []string{hole + " external accepted: accepted by testdata/old.json until " + day}},
		"prove":                          {green: true},
		"prove at once":                  {green: true},
		"prove a hole":                   {want: []string{hole}},
		"prove nothing":                  {},
		"prove routes":                   {green: true},
		"not the real one":               {none: true},
		"prove what is not the real one": {none: true},
		"prove a hole in what is not the real one": {none: true},
		"stopped":               {none: true},
		"skipped":               {none: true, green: true},
		"killed":                {none: true},
		"build stopped":         {none: true},
		"build panicked":        {none: true},
		"caught without a test": {none: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			folder := filepath.Join(t.TempDir(), "new", "results")
			// What an earlier run left: a whole and a partial file, and one of a second call.
			var old sarifFile
			for number := 1; number < 4; number++ {
				if err := old.name(thisPackage, "TestSarifCase", number); err != nil {
					t.Fatal(err)
				}
				writeText(t, filepath.Join(folder, old.base+wholeEnd), "old")
				writeText(t, filepath.Join(folder, old.base+partialEnd), "old")
			}
			writeText(t, filepath.Join(folder, "another.sarif"), "of somebody else")
			out, green := runSarif(t, name, folder)
			if text := readText(t, filepath.Join(folder, "another.sarif")); text != "of somebody else" {
				t.Errorf("another file was changed: %q", text)
			}
			_ = os.Remove(filepath.Join(folder, "another.sarif"))
			if name == "caught without a test" { // it has another name, and two calls
				if got := sarifIn2(t, folder); len(got) != 2+6 {
					t.Errorf("got %v\n%s", got, out)
				}
				return
			}
			files := sarifIn(t, folder)
			if green != tt.green || tt.none != (len(files) == 0) || len(files) > 1 {
				t.Fatalf("green %v, files %v\n%s", green, files, out)
			}
			for file, run := range files {
				if strings.HasSuffix(file, partialEnd) != tt.partial || !strings.Contains(out, "wrote "+file) || strings.Contains(out, "Upload it as a partial result") != tt.partial {
					t.Errorf("%s: partial should be %v\n%s", file, tt.partial, out)
				}
				if got := resultsOf(run); !sameNames(got, tt.want) {
					t.Errorf("got  %q\nwant %q", got, tt.want)
				}
				if text := fmt.Sprint(run); strings.Contains(text, "INCONCLUSIVE") || strings.Contains(text, "nowhere") {
					t.Errorf("it shows what was not judged: %s", text)
				}
				if name := "GoHardenX " + thisPackage + ".TestSarifCase"; run.Tool.Driver.Name != name {
					t.Errorf("tool %q, want %q", run.Tool.Driver.Name, name)
				}
			}
			if strings.Contains(out, folder) {
				t.Errorf("the log shows the full path:\n%s", out)
			}
		})
	}
}

// sarifIn2 only lists the files.
func sarifIn2(t *testing.T, folder string) []string {
	t.Helper()
	var out []string
	for name := range filesIn(t, folder) {
		out = append(out, name)
	}
	return out
}

// A hole is the same one for other programs if only its users or its evidence changed.
func TestSarifSameHole(t *testing.T) {
	prints := map[string]bool{}
	texts := map[string]bool{}
	for _, name := range []string{"hole", "smaller hole", "unjudged"} {
		folder := t.TempDir()
		out, _ := runSarif(t, name, folder)
		for _, run := range sarifIn(t, folder) {
			for _, res := range run.Results {
				prints[res.Prints["gohardenx/v1"]], texts[res.Message.Text] = true, true
			}
		}
		if len(prints) != 1 {
			t.Errorf("after %s: %v\n%s", name, prints, out)
		}
	}
	if len(texts) < 2 {
		t.Errorf("the cases do not differ: %v", texts)
	}
	f := &sarifFile{tool: "x"}
	r := &report{held: 1, findings: []*finding{new(proven(foreignObject, readDoc)), new(proven(foreignObject, readDoc))}}
	r.findings[0].evidence, r.findings[0].statuses, r.findings[1].evidence = "one way", []int{200}, "another way"
	both := string(f.sarif(r, ""))
	if strings.Count(both, `"ruleId"`) != 1 || !strings.Contains(both, "one way") || !strings.Contains(both, "another way") {
		t.Errorf("two ways on one route: %s", both)
	}
	other := &sarifFile{tool: "y"} // another test can find the same hole, and has its own list
	printOf := regexp.MustCompile(`"gohardenx/v1": "[0-9a-f]+"`)
	if a, b := printOf.FindString(both), printOf.FindString(string(other.sarif(r, ""))); a == b || a == "" {
		t.Errorf("two tests have the same fingerprint: %s", a)
	}
	// One of them is accepted, so the hole is open.
	r.findings[1].exception = &Exception{Reason: "because", Until: "2027-01-31"}
	r.accepted, r.findings = r.findings[1:], r.findings[:1]
	if text := string(f.sarif(r, "")); strings.Contains(text, "suppressions") || strings.Count(text, `"ruleId"`) != 1 {
		t.Errorf("one is not accepted: %s", text)
	}
	r.inBaseline, r.findings = r.findings, nil
	if text := string(f.sarif(r, "")); strings.Count(text, `"justification"`) != 2 {
		t.Errorf("both are accepted: %s", text)
	}
}

// What the file says of an attack and of the routes, for the readers that sort by it.
func TestSarifTexts(t *testing.T) {
	warnings := []string{"GHX-HEADER-", "GHX-COOKIE-", "GHX-CACHE-", "GHX-RULE-"}
	for _, e := range catalog {
		rule := e.sarif()
		level := map[bool]string{true: "warning", false: "error"}[slices.ContainsFunc(warnings, func(s string) bool { return strings.HasPrefix(e.ID, s) })]
		want := []string{"security"}
		for _, c := range e.CWE {
			want = append(want, "external/cwe/cwe-"+strings.TrimPrefix(c, "CWE-"))
		}
		if rule.Default.Level != level || !slices.Equal(rule.Properties.Tags, want) {
			t.Errorf("%s: %s %q, want %s %q", e.ID, rule.Default.Level, rule.Properties.Tags, level, want)
		}
	}
	for name, tt := range map[string]struct {
		route  string
		routes []string
		want   string
	}{
		"one route":           {"GET /a", nil, `[{"fullyQualifiedName":"GET /a","kind":"resource"}]`},
		"a route, and others": {"GET /a", []string{"GET /b", "GET /c"}, `[{"fullyQualifiedName":"GET /a","kind":"resource"},{"fullyQualifiedName":"GET /b","kind":"resource"},{"fullyQualifiedName":"GET /c","kind":"resource"}]`},
		"only others":         {"", []string{"GET /b"}, `[{"fullyQualifiedName":"GET /b","kind":"resource"}]`},
		"none":                {"", nil, `null`},
	} {
		f := proven(foreignObject, tt.route)
		f.routes = tt.routes
		text := (&sarifFile{uri: "x_test.go", line: 1}).sarif(&report{held: 1, findings: []*finding{&f}}, "")
		var log sarifLog
		if err := json.Unmarshal(text, &log); err != nil {
			t.Fatal(err)
		}
		if got, err := json.Marshal(log.Runs[0].Results[0].Locations[0].Logical); err != nil || string(got) != tt.want || strings.Contains(string(text), `"fullyQualifiedName": ""`) {
			t.Errorf("%s: %v\ngot  %s\nwant %s", name, err, got, tt.want)
		}
	}
}

// Only a run that judged everything may close what other programs know.
func TestSarifWhole(t *testing.T) {
	hole, noRule, noMethod := proven(foreignObject, readDoc), noRules([]string{readDoc}, []string{""}), proven(methodNoRule, readDoc)
	unclear := finding{verdict: inconclusive, title: "x"}
	for name, tt := range map[string]struct {
		r    report
		want bool
	}{
		"green":                       {report{held: 1}, true},
		"a hole":                      {report{held: 1, findings: []*finding{&hole}}, true},
		"accepted holes":              {report{held: 1, accepted: []*finding{&hole}, inBaseline: []*finding{&hole}}, true},
		"no check":                    {report{}, false},
		"a hole and no check":         {report{findings: []*finding{&hole}}, false},
		"not judged":                  {report{held: 1, findings: []*finding{&hole, &unclear}}, false},
		"not judged, and accepted":    {report{held: 1, accepted: []*finding{&unclear}}, false},
		"no rule":                     {report{held: 1, findings: []*finding{&noRule}}, false},
		"no rule for a method":        {report{held: 1, findings: []*finding{&noMethod}}, false},
		"no rule, in the baseline":    {report{held: 1, inBaseline: []*finding{&noRule}}, false},
		"no rule for it, in the file": {report{held: 1, inBaseline: []*finding{&noMethod}}, false},
	} {
		if got := tt.r.whole(); got != tt.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// Each call has a file and a tool of its own, and a second run of the test takes the same ones.
func TestSarifSeveralCalls(t *testing.T) {
	folder := t.TempDir()
	for _, args := range [][]string{nil, {"-test.count=2"}} {
		out, _ := runSarif(t, "two runs", folder, args...)
		got := map[string][]string{}
		for _, run := range sarifIn(t, folder) {
			got[run.Tool.Driver.Name] = resultsOf(run)
		}
		first, second := "GoHardenX "+thisPackage+".TestSarifCase", "GoHardenX "+thisPackage+".TestSarifCase (2)"
		if len(got) != 2 || len(got[first]) != 1 || got[second] != nil {
			t.Errorf("%q: got %q\n%s", args, got, out)
		}
	}
	// The next version of the test has one call, and nothing stays of the second.
	if out, _ := runSarif(t, "green", folder); len(sarifIn(t, folder)) != 1 {
		t.Errorf("got %v\n%s", sarifIn2(t, folder), out)
	}
	if out, green := runSarif(t, "caught with the name of a test", folder); !green || len(sarifIn(t, folder)) != 1 {
		t.Errorf("green %v, %v\n%s", green, sarifIn2(t, folder), out)
	}
	out, green := runSarif(t, "run and prove", folder)
	files := sarifIn(t, folder)
	for name, run := range files {
		if len(run.Results) > 0 { // without the check of the owner, there is a hole
			t.Errorf("%s has a result of an application without a defence: %q", name, resultsOf(run))
		}
	}
	if !green || len(files) != 2 {
		t.Errorf("green %v, %d files\n%s", green, len(files), out)
	}
}

// Whatever a part of a test is called, its file is in the folder, and no other part has the same.
func TestSarifNames(t *testing.T) {
	around := t.TempDir()
	folder := filepath.Join(around, "a", "b")
	out, _ := runSarif(t, "parts", folder)
	tools, files := map[string]bool{}, map[string]bool{}
	for name, run := range sarifIn(t, folder) {
		if !regexp.MustCompile(`^gohardenx-attack\.TestSarifCase_[A-Za-z0-9_.-]*-[0-9a-f]{16}\.sarif$`).MatchString(name) || len(name) > 110 {
			t.Errorf("the name %q", name)
		}
		tools[strings.ToLower(run.Tool.Driver.Name)], files[strings.ToLower(name)] = true, true
	}
	parts := strings.Count(out, "--- FAIL: TestSarifCase/")
	if parts != 14 || len(files) != parts || len(tools) < parts-1 { // a and A only differ in their size
		t.Errorf("%d parts, %d files, %d tools\n%s", parts, len(files), len(tools), out)
	}
	var all []string
	_ = filepath.WalkDir(around, func(path string, d fs.DirEntry, _ error) error {
		if !d.IsDir() {
			all = append(all, path)
		}
		return nil
	})
	if len(all) != len(files) {
		t.Errorf("something is outside: %q", all)
	}

	// Two packages that end in the same word, and long names that are the same at the beginning and the end.
	seen := map[string]string{}
	long := strings.Repeat("é", 200)
	for _, c := range [][2]string{{"example.test/a/app", "TestX"}, {"example.test/b/app", "TestX"}, {"example.test/a/app", "Testx"}, {"x", "Test/" + long + "1"}, {"x", "Test/" + long + "2"}, {"x", "Test" + long + "/2"}} {
		for number := 1; number < 3; number++ {
			var f sarifFile
			if err := f.name(c[0], c[1], number); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"tool " + f.tool, "file " + strings.ToLower(f.base)} {
				if old, ok := seen[name]; ok || !utf8.ValidString(name) {
					t.Errorf("%q and %q are both %s", c, old, name)
				}
				seen[name] = fmt.Sprint(c, number)
			}
		}
	}
}

// Without a file, the test must be red, or everybody believes that there is one.
func TestSarifNotWritten(t *testing.T) {
	dir := t.TempDir()
	writeText(t, filepath.Join(dir, "file"), "text")
	folders := map[string]string{"results": `"results" is not a full path, and go test runs each package in its own folder; write GOHARDENX_SARIF="$PWD/results"`,
		"./x": "is not a full path", "..": "is not a full path", filepath.Join(dir, "file"): "no file was written: ", filepath.Join(dir, "file", "below"): "no file was written: "}
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		closed := filepath.Join(dir, "closed")
		if err := os.Mkdir(closed, 0o500); err != nil {
			t.Fatal(err)
		}
		folders[closed] = "no file was written: "
	}
	var f sarifFile
	if err := f.name(thisPackage, "TestSarifCase", 1); err != nil {
		t.Fatal(err)
	}
	stuck := filepath.Join(dir, "stuck") // the old file cannot be removed
	writeText(t, filepath.Join(stuck, f.base+wholeEnd, "x"), "")
	folders[stuck] = "the one of an earlier run is still there: "
	for folder, want := range folders {
		for _, name := range []string{"green", "prove"} {
			out, green := runSarif(t, name, folder)
			if green || strings.Count(out, "gohardenx: GOHARDENX_SARIF: no file was written: ") != 1 || !strings.Contains(out, want) || !strings.Contains(out, "0 broken, 0 inconclusive, ") {
				t.Errorf("%s in %s: green %v, want %q\n%s", name, folder, green, want, out)
			}
		}
	}
	if got := filesAround(t, dir); len(got) != 2 {
		t.Errorf("something is left: %q", got)
	}
	// An empty variable is none, and nothing says so.
	if out, green := runSarif(t, "green", ""); !green || strings.Contains(out, "SARIF:") {
		t.Errorf("switched off: green %v\n%s", green, out)
	}
	// The summary of GitHub has it too.
	summary := emptyFile(t)
	cmd := exec.Command(os.Args[0], "-test.run=^TestSarifCase$", "-sarif-case=green") // #nosec G204
	cmd.Env = append(onGitHub(summary), sarifVar+"=results")
	if err := cmd.Run(); err == nil || !strings.Contains(readText(t, summary), "GOHARDENX_SARIF: no file was written: ") {
		t.Errorf("%v: the summary is %q", err, readText(t, summary))
	}
}

func filesAround(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, _ error) error {
		if d != nil && !d.IsDir() {
			out = append(out, path)
		}
		return nil
	})
	return out
}

// The place of the test is never a full path: that has the name of the user in it.
func TestSarifPlace(t *testing.T) {
	dir := t.TempDir()
	info := &debug.BuildInfo{Path: "example.test/shop/app.test", Main: debug.Module{Path: "example.test/shop"}}
	put := func(name string) string {
		writeText(t, filepath.Join(dir, name), "")
		return filepath.Join(dir, name)
	}
	inModule := put("code/app/x_test.go")
	put("code/go.mod")
	if got := inRepository(inModule, "example.test/shop/app", info); got != "app/x_test.go" {
		t.Errorf("in a module: %q", got)
	}
	put("code/app/go.mod") // one module in another, in one repository
	put(".git/HEAD")
	if got := inRepository(inModule, "example.test/shop/app", info); got != "code/app/x_test.go" {
		t.Errorf("in a repository: %q", got)
	}
	for file, want := range map[string]string{
		filepath.Join(dir, "gone", "x_test.go"): "app/x_test.go",
		"example.test/shop/app/x_test.go":       "app/x_test.go", // -trimpath, and the binary is somewhere else
	} {
		if got := inRepository(file, "example.test/shop/app", info); got != want {
			t.Errorf("%s: %q", file, got)
		}
	}
	if got := inRepository(filepath.Join(dir, "gone", "x_test.go"), "", nil); got != "x_test.go" {
		t.Errorf("without any information: %q", got)
	}
	for version, m := range map[string]*debug.Module{
		"0.9.0": {Path: "github.com/synt0x-lab/gohardenx", Version: "v0.9.0"},
		"":      {Path: "github.com/synt0x-lab/gohardenx", Version: "v0.0.0", Replace: &debug.Module{Path: "../gohardenx"}},
	} {
		if got := releaseOf(&debug.BuildInfo{Deps: []*debug.Module{{Path: "x", Version: "v3.0.0"}, m}}); got != version {
			t.Errorf("version %q, want %q", got, version)
		}
	}
}

// Without a test file among the calls, the place is that of the helper, and always one that the format allows.
func TestSarifPlaceOfAHelper(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{".git/HEAD", "web/go.mod", "web/app/app_test.go", "web/sec/sec.go", "web/vendor/example.test/lib/lib.go", ".cache/mod/example.test/lib@v1.0.0/lib.go", "lib/lib.go"} {
		text := ""
		if strings.HasSuffix(name, "app_test.go") {
			text = "package app\n\nfunc TestShop() {}\n"
		}
		writeText(t, filepath.Join(dir, filepath.FromSlash(name)), text)
	}
	info := &debug.BuildInfo{Path: "example.test/shop/app.test", Main: debug.Module{Path: "example.test/shop"}, Deps: []*debug.Module{{Path: "example.test/shop/tools"}, {Path: "example.test/lib"}}}
	in := func(name string) string {
		if filepath.IsAbs(name) || strings.HasPrefix(name, "example.test") || name == "" {
			return name
		}
		return filepath.Join(dir, filepath.FromSlash(name))
	}
	type call struct{ function, file string }
	of := call{homePackage + ".Run", "/src/gohardenx/attack/run.go"}
	here := startFolder
	defer func() { startFolder = here }()
	for name, tt := range map[string]struct {
		calls  []call
		folder string // where the test runs
		want   string
	}{
		"a helper":                         {[]call{of, {"example.test/shop/sec.Check", "web/sec/sec.go"}}, "web/app", "web/sec/sec.go:7"},
		"the test comes first":             {[]call{of, {"example.test/shop/sec.Check", "web/sec/sec.go"}, {"example.test/shop/app.TestShop", "web/app/app_test.go"}}, "web/app", "web/app/app_test.go:7"},
		"another module of ours":           {[]call{of, {"example.test/lib.Check", "lib/lib.go"}}, "web/app", "lib/lib.go:7"},
		"-trimpath":                        {[]call{of, {"example.test/shop/sec.Check", "example.test/shop/sec/sec.go"}}, "web/app", "web/sec/sec.go:7"},
		"without the source":               {[]call{of, {"example.test/shop/sec.Check", "/gone/web/sec/sec.go"}}, "", "sec/sec.go:7"},
		"the root of the module, gone":     {[]call{of, {"example.test/shop.Check", "/gone/web/shop.go"}}, "", "shop.go:7"},
		"vendor":                           {[]call{of, {"example.test/lib.Check", "web/vendor/example.test/lib/lib.go"}}, "web/app", "web/app/app_test.go:3"},
		"a cache in the repository":        {[]call{of, {"example.test/lib.Check", ".cache/mod/example.test/lib@v1.0.0/lib.go"}}, "web/app", "web/app/app_test.go:3"},
		"a module in the folder of ours":   {[]call{of, {"example.test/shop/tools.Check", "/mod/example.test/shop/tools@v1.0.0/tools.go"}}, "web/app", "web/app/app_test.go:3"},
		"only Go and gohardenx":            {[]call{of, {"testing.tRunner", "/usr/go/src/testing/testing.go"}}, "web/app", "web/app/app_test.go:3"},
		"gohardenx in the repository":      {[]call{{homePackage + ".Run", "lib/lib.go"}}, "web/app", "web/app/app_test.go:3"},
		"only those, and without a source": {[]call{of, {"testing.tRunner", "/usr/go/src/testing/testing.go"}}, "", "go.mod:1"},
		"only those, and no such test":     {[]call{of}, "web/sec", "web/go.mod:1"},
		"nothing is known":                 {nil, "", "go.mod:1"},
	} {
		startFolder = t.TempDir()
		if tt.folder != "" {
			startFolder = in(tt.folder)
		}
		var frames []runtime.Frame
		for _, c := range tt.calls {
			frames = append(frames, runtime.Frame{Function: c.function, File: in(c.file), Line: 7})
		}
		if uri, line := calledFrom(frames, "TestShop/part", info); fmt.Sprintf("%s:%d", uri, line) != tt.want {
			t.Errorf("%s: %s:%d, want %s", name, uri, line, tt.want)
		}
	}
}

// The names are those that Go gives the functions.
func TestSarifTestPackage(t *testing.T) {
	here := startFolder
	defer func() { startFolder = here }()
	dir := t.TempDir()
	put := func(name, pkg, test string) {
		writeText(t, filepath.Join(dir, name), "package "+pkg+"\n\nvar text = `\nfunc TestText(t *testing.T) {}\n`\n\nfunc "+test+"() {}\n")
	}
	put("in/a_test.go", "v2", "TestShop")
	put("beside/a_test.go", "v2_test", "TestShop")
	put("both/a_test.go", "v2", "TestShop")
	put("both/b_test.go", "v2_test", "TestShop")
	put("others/a_test.go", "v2", "TestOther")
	put("others/b_test.go", "v2_test", "TestShops")
	put("method/a_test.go", "v2", "(x T) TestShop")
	writeText(t, filepath.Join(dir, "bad", "a_test.go"), "package")
	const pkg = "example.test/shop/v2.x"
	for _, tt := range []struct {
		folder, calls, want string
	}{
		{"both", "example.test/shop/v2%2ex.TestShop", pkg},
		{"both", "example.test/shop/v2%2ex.TestShop.func1", pkg},
		{"both", "example.test/shop/v2%2ex_test.TestShop", pkg + "_test"},
		{"both", "example.test/shop/v2%2ex_test.helper[...]", pkg + "_test"},
		{"both", "example.test/shop/v2%2ex_test.G[map[string]example.test/a/b.T]", pkg + "_test"},
		{"both", "example.test/shop/v2%2ex.TestShop example.test/shop/v2%2ex_test.TestShop", pkg + "_test"}, // one calls the other
		{"both", "example.test/shop/v2%2ex.Exported", ""},
		{"both", "example.test/shop/v2%2ex.TestShops", ""},
		{"both", "example.test/shop/sec.Check", ""},
		{"both", "", ""},
		{"in", "example.test/shop/sec.Check", pkg},
		{"beside", "example.test/shop/sec.Check", pkg + "_test"},
		{"beside", "example.test/shop/v2%2ex.Exported", pkg + "_test"},
		{"others", "example.test/shop/sec.Check", ""},
		{"method", "example.test/shop/sec.Check", ""},
		{"bad", "example.test/shop/sec.Check", ""},
		{"gone", "example.test/shop/sec.Check", ""},
	} {
		startFolder = filepath.Join(dir, tt.folder)
		frames := []runtime.Frame{{Function: homePackage + ".Run"}}
		for _, f := range strings.Fields(tt.calls) {
			frames = append(frames, runtime.Frame{Function: f})
		}
		got, sure := testPackage(frames, pkg, "TestShop/part")
		if want := tt.want; want == "" && (sure || got != pkg+"(_test)") || want != "" && (!sure || got != want) {
			t.Errorf("%s, %s: %s, sure %v, want %q", tt.folder, tt.calls, got, sure, want)
		}
	}
}

// One folder can have two tests with the same name, and Run can be in a helper that no test file calls.
func TestSarifSameName(t *testing.T) {
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	put := func(name, text string) { writeText(t, filepath.Join(dir, filepath.FromSlash(name)), text) }
	put(".git/HEAD", "")
	put("web/go.mod", "module example.test/shop\n\ngo 1.26\n\nrequire github.com/synt0x-lab/gohardenx v0.0.0\n\nreplace github.com/synt0x-lab/gohardenx => "+root+"\n")
	put("web/sec/sec.go", `package sec

import (
	"io"
	"net/http"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/attack"
)

func run(t *testing.T, hole bool) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		switch name, _, _ := r.BasicAuth(); {
		case name == "" && (r.URL.Path != "/all" || !hole):
			w.WriteHeader(http.StatusUnauthorized)
		case r.URL.Path == "/all":
			_, _ = io.WriteString(w, "everything")
		default:
			_, _ = io.WriteString(w, "hello "+name)
		}
	})
	attack.Run(t, attack.Spec{
		Target: attack.Handler(h), Routes: []string{"GET /me", "GET /all"}, LoginCheck: "GET /me",
		Actors: []attack.Actor{{Name: "anna", Role: "user", Sees: "hello anna", Login: func() (attack.Auth, error) {
			return func(r *http.Request) error { r.SetBasicAuth("anna", "x"); return nil }, nil
		}}},
		Rules:      access.Rules{"GET /me": access.SignedIn, "GET /all": access.SignedIn},
		Requests:   map[string]attack.Request{"GET /all": {Shows: "everything"}},
		NotChecked: []attack.NotChecked{{Check: attack.NoStore, Reason: "not here"}},
	})
}

func Hole(t *testing.T) { run(t, true) }
func Good(t *testing.T) { run(t, false) }

func Alone(t *testing.T, hole bool, done chan int) { defer close(done); run(t, hole) }
`)
	test := func(name, pkg string, tests ...string) {
		put("web/"+name, "package "+pkg+"\n\nimport (\n\t\"testing\"\n\n\t\"example.test/shop/sec\"\n)\n\n"+strings.Join(tests, "\n")+"\n")
	}
	test("dup/a_test.go", "dup", "func TestShop(t *testing.T) { sec.Hole(t) }")
	test("dup/b_test.go", "dup_test", "func TestShop(t *testing.T) { sec.Good(t) }")
	test("atonce/a_test.go", "atonce", "func TestShop(t *testing.T) { t.Parallel(); sec.Hole(t) }")
	test("atonce/b_test.go", "atonce_test", "func TestShop(t *testing.T) { t.Parallel(); sec.Good(t) }")
	test("parts/a_test.go", "parts", `func TestShop(t *testing.T) { t.Run("sec", sec.Hole) }`)
	test("parts/b_test.go", "parts_test", `func TestShop(t *testing.T) { t.Run("sec", sec.Good) }`)
	for _, name := range []string{"alone", "alone_test"} { // no function of the test is among the calls
		test("alone/"+name+"_x_test.go", name, "func TestShop(t *testing.T) { done := make(chan int); go sec.Alone(t, "+strconv.FormatBool(name == "alone")+", done); <-done }")
	}
	test("app/a_test.go", "app", `func TestHelper(t *testing.T) { t.Run("sec", sec.Hole) }`,
		"func TestGo(t *testing.T) { done := make(chan int); go func() { defer close(done); sec.Hole(t) }(); <-done }")
	test("app/b_test.go", "app_test", `func TestBeside(t *testing.T) { t.Run("sec", sec.Hole) }`)
	start := func(at string, folder, program string, args ...string) string {
		t.Helper()
		cmd := exec.Command(program, args...) // #nosec G204
		cmd.Dir = at
		cmd.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=-mod=mod", "GOPROXY=off", sarifVar+"="+folder)
		out, err := cmd.CombinedOutput()
		if exit := new(exec.ExitError); err != nil && !errors.As(err, &exit) {
			t.Fatal(err)
		}
		return string(out)
	}
	// What is in the files: the tool, whether the file is partial, and the results with their places.
	read := func(folder string) []string {
		t.Helper()
		var out []string
		for name, text := range filesIn(t, folder) {
			var log sarifLog
			if err := json.Unmarshal([]byte(text), &log); err != nil || strings.Contains(text, dir) {
				t.Errorf("%s: %v\n%s", name, err, text)
				continue
			}
			line := strings.TrimPrefix(log.Runs[0].Tool.Driver.Name, "GoHardenX example.test/shop/")
			if strings.HasSuffix(name, partialEnd) {
				line += " partial"
			}
			for _, res := range log.Runs[0].Results {
				at := res.Locations[0].Physical
				if at.Region.Line < 1 {
					t.Errorf("%s: line %d", name, at.Region.Line)
				}
				line += " " + res.RuleID + " " + at.Artifact.URI
			}
			out = append(out, line)
		}
		slices.Sort(out)
		return out
	}
	want := []string{
		"alone(_test).TestShop (2) partial",
		"alone(_test).TestShop partial GHX-ACCESS-01 web/sec/sec.go",
		"app.TestGo GHX-ACCESS-01 web/app/a_test.go",
		"app.TestHelper/sec GHX-ACCESS-01 web/sec/sec.go",
		"app_test.TestBeside/sec GHX-ACCESS-01 web/sec/sec.go",
		"atonce.TestShop GHX-ACCESS-01 web/atonce/a_test.go",
		"atonce_test.TestShop",
		"dup.TestShop GHX-ACCESS-01 web/dup/a_test.go",
		"dup_test.TestShop",
		"parts(_test).TestShop/sec partial GHX-ACCESS-01 web/sec/sec.go",
		"parts(_test).TestShop/sec#01 partial",
	}
	web := filepath.Join(dir, "web")
	for _, args := range [][]string{nil, {"-trimpath"}} {
		folder := filepath.Join(t.TempDir(), "results")
		for range 2 { // the second run takes the same names
			out := start(web, folder, "go", append(append([]string{"test", "-count=1"}, args...), "./...")...)
			if got := read(folder); !slices.Equal(got, want) || strings.Count(out, "Give one of them another name") != 2 { // a green one is silent
				t.Errorf("%q:\ngot  %q\nwant %q\n%s", args, got, want, out)
			}
		}
	}
	folder := t.TempDir()
	certain := slices.DeleteFunc(slices.Clone(want), func(s string) bool { return strings.Contains(s, "(_test)") })
	if out := start(web, folder, "go", "test", "-count=2", "./app", "./dup", "./atonce"); !slices.Equal(read(folder), certain) {
		t.Errorf("-count=2:\ngot  %q\nwant %q\n%s", read(folder), certain, out)
	}

	// A binary that runs where the source is not.
	binary, away := filepath.Join(dir, "app.test.exe"), t.TempDir()
	if out := start(web, "", "go", "test", "-c", "-trimpath", "-o", binary, "./app"); !exists(binary) {
		t.Fatal(out)
	}
	folder = t.TempDir()
	out := start(away, folder, binary)
	if got, want := read(folder), []string{
		"app(_test).TestBeside/sec partial GHX-ACCESS-01 sec/sec.go",
		"app(_test).TestHelper/sec partial GHX-ACCESS-01 sec/sec.go",
		"app.TestGo GHX-ACCESS-01 app/a_test.go",
	}; !slices.Equal(got, want) {
		t.Errorf("without the source:\ngot  %q\nwant %q\n%s", got, want, out)
	}
}

// go test runs packages at the same time, each in its own folder.
func TestSarifOfAProject(t *testing.T) {
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	put := func(name, text string) { writeText(t, filepath.Join(dir, name), text) }
	put(".git/HEAD", "")
	put("web/go.mod", "module example.test/shop\n\ngo 1.26\n\nrequire github.com/synt0x-lab/gohardenx v0.0.0\n\nreplace github.com/synt0x-lab/gohardenx => "+root+"\n")
	packages := []string{"web/app", "web/internal/app", "web/my app"}
	for _, p := range packages {
		put(p+"/app_test.go", `package app

import (
	"io"
	"net/http"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/attack"
)

func TestSecurity(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		switch name, _, _ := r.BasicAuth(); {
		case r.URL.Path == "/all":
			_, _ = io.WriteString(w, "everything")
		case name == "":
			w.WriteHeader(http.StatusUnauthorized)
		default:
			_, _ = io.WriteString(w, "hello " + name)
		}
	})
	attack.Run(t, attack.Spec{
		Target: attack.Handler(h), Routes: []string{"GET /me", "GET /all"}, LoginCheck: "GET /me",
		Actors: []attack.Actor{{Name: "anna", Role: "user", Sees: "hello anna", Login: func() (attack.Auth, error) {
			return func(r *http.Request) error { r.SetBasicAuth("anna", "x"); return nil }, nil
		}}},
		Rules:      access.Rules{"GET /me": access.SignedIn, "GET /all": access.SignedIn},
		Requests:   map[string]attack.Request{"GET /all": {Shows: "everything"}},
		NotChecked: []attack.NotChecked{{Check: attack.NoStore, Reason: "not here"}},
	})
}
`)
	}
	packages = packages[:2] // go takes no space in the name of a package
	if err := os.RemoveAll(filepath.Join(dir, "web", "my app")); err != nil {
		t.Fatal(err)
	}
	run := func(folder string, args ...string) string {
		t.Helper()
		cmd := exec.Command("go", append([]string{"test", "-count=1"}, args...)...) // #nosec G204
		cmd.Dir = filepath.Join(dir, "web")
		cmd.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=-mod=mod", "GOPROXY=off", sarifVar+"="+folder)
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Errorf("%q is green:\n%s", args, out)
		}
		return string(out)
	}
	for _, args := range [][]string{{"./..."}, {"-trimpath", "./..."}} {
		folder := filepath.Join(t.TempDir(), "results")
		out := run(folder, args...)
		var got []string
		for name, text := range filesIn(t, folder) {
			var log sarifLog
			if err := json.Unmarshal([]byte(text), &log); err != nil || strings.Contains(text, dir) || strings.Contains(text, root) {
				t.Errorf("%s: %v\n%s", name, err, text)
				continue
			}
			for _, res := range log.Runs[0].Results {
				got = append(got, log.Runs[0].Tool.Driver.Name+" "+res.RuleID+" "+res.Locations[0].Physical.Artifact.URI)
			}
		}
		want := []string{"GoHardenX example.test/shop/app.TestSecurity GHX-ACCESS-01 web/app/app_test.go", "GoHardenX example.test/shop/internal/app.TestSecurity GHX-ACCESS-01 web/internal/app/app_test.go"}
		if !sameNames(got, want) {
			t.Errorf("%q: got %q, want %q\n%s", args, got, want, out)
		}
	}
	before := filesAround(t, filepath.Join(dir, "web"))
	if out := run("results", "./..."); strings.Count(out, `write GOHARDENX_SARIF="$PWD/results"`) != len(packages) {
		t.Errorf("a folder without its full path:\n%s", out)
	}
	if after := filesAround(t, filepath.Join(dir, "web")); !slices.Equal(before, after) {
		t.Errorf("there are new files: %q", after)
	}
	folder := t.TempDir()
	if out := run(folder, "app/app_test.go"); !strings.Contains(out, "go does not say which package this is") || len(filesIn(t, folder)) != 0 {
		t.Errorf("with the name of a file:\n%s", out)
	}
}

// The file has the texts of the report, and those never have a secret.
func TestSarifHasNoSecrets(t *testing.T) {
	const password = "correct-horse-battery"
	s := newTiny().spec()
	l := &logbook{}
	l.logging(&s, func(r *http.Request, _ http.Header) string { return fmt.Sprint(r.Header) })
	for i := range s.Actors {
		login := s.Actors[i].Login
		s.Actors[i].Login = func() (Auth, error) {
			auth, err := login()
			return func(r *http.Request) error { r.Header.Set("X-Api-Key", password); return auth(r) }, err
		}
	}
	s.Actors[0].Login = func() (Auth, error) {
		return func(r *http.Request) error {
			r.Header.Set("X-User", "anna")
			r.Header.Set("X-Api-Key", password+"-anna")
			return nil
		}, nil
	}
	r := check(s)
	text := string((&sarifFile{}).sarif(r, ""))
	if !strings.Contains(text, secretInLog) || strings.Contains(text, password) {
		t.Errorf("got %s", text)
	}
	for line := range strings.SplitSeq(r.findings[0].evidence, "\n") {
		if !strings.Contains(text, line) {
			t.Errorf("%q is missing", line)
		}
	}
}
