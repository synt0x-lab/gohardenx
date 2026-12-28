package attack

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
)

const (
	thisPackage  = "github.com/synt0x-lab/gohardenx/attack"
	summaryTitle = "### gohardenx: a test failed"
	summaryEnd   = "The complete report is in the log of this step."
)

// onGitHub is the environment of a test in GitHub Actions.
func onGitHub(file string) []string {
	return append(os.Environ(), "GITHUB_ACTIONS=true", "GITHUB_STEP_SUMMARY="+file)
}

func emptyFile(t *testing.T) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "summary.md")
	writeText(t, file, "")
	return file
}

// evil is a name that wants to get out of a code block. No line of the summary may have the word
// EVIL outside of one.
const evil = "x\n```\n~~~\n# EVIL ![EVIL](https://evil.example/a.png) [EVIL](https://evil.example) <img src=EVIL> @EVIL\r\u202e\x1b[2J\u2028EVIL"

// catcher is a testing.TB for a test that expects a failure.
type catcher struct {
	testing.TB
	caught int
}

func (c *catcher) Helper()               {}
func (c *catcher) Name() string          { return "TestCaught" }
func (c *catcher) Errorf(string, ...any) { c.caught++ }

func runCaught(t *testing.T, c *catcher) {
	if Run(c, everybodyReads().spec(nil)); c.caught != 1 {
		t.Errorf("%d failures, want 1", c.caught)
	}
}

var summaryCase = flag.String("summary-case", "", "run one case of TestSummaryCase, most of which are meant to fail")

var summaryCases = map[string]func(t *testing.T){
	"green":                 func(t *testing.T) { Run(t, newProofApp().spec(nil)) },
	"broken":                func(t *testing.T) { Run(t, everybodyReads().spec(nil)); t.Log("the test went on") },
	"inconclusive":          func(t *testing.T) { s := newProofApp().spec(nil); s.Actors[0].Sees = "nothing"; Run(t, s) },
	"caught":                func(t *testing.T) { runCaught(t, &catcher{TB: t}) },
	"caught without a test": func(t *testing.T) { runCaught(t, &catcher{}) },
	"lists": func(t *testing.T) {
		s := everybodyReads().spec(nil)
		delete(s.Rules, adminNow)
		delete(s.Requests, adminNow)
		s.LeftOut = []LeftOut{{Routes: []string{adminNow}, Reason: "LEFT-OUT-REASON"}}
		s.SkipChecks[Headers] = "SKIP-REASON"
		Run(t, s)
	},
	"accepted": func(t *testing.T) {
		s := withHole()
		s.Exceptions = []Exception{accepted()}
		s.Exceptions[0].Until, s.Exceptions[0].Reason = "2999-01-01", "ACCEPTED-REASON"
		s.Routes = append(s.Routes, "GET /more")
		Run(t, s)
	},
	"evil": func(t *testing.T) {
		s := everybodyReads().spec(nil)
		for i := range s.Actors {
			s.Actors[i].Name += evil
		}
		s.Routes = append(s.Routes, "GET /"+evil)
		s.Exceptions = []Exception{{Route: readDoc, Finding: evil, Reason: evil, Until: evil}}
		t.Run(evil, func(t *testing.T) { Run(t, s) })
		s.Exceptions = nil
		t.Run(evil, func(t *testing.T) { Run(t, s) })
	},
	"evil proofs": func(t *testing.T) {
		builds := func(late func(string, string) bool) func(*testing.T, string) Spec {
			return func(_ *testing.T, off string) Spec {
				a, tr := newProofApp(), &Trace{}
				if off != "" {
					a.mayRead, a.late = traced(tr, evil), late
				}
				return a.spec(tr)
			}
		}
		build, held := builds(everyone), builds(ownerOnly)
		t.Run("Prove", func(t *testing.T) { Prove(t, held, evil) })
		t.Run("Runs", func(t *testing.T) {
			ProveRoutes(t, build, Proof{Defence: evil, Routes: []string{readDoc}, Runs: []string{evil + "2"}})
		})
		t.Run("no Trace", func(t *testing.T) {
			without := func(t *testing.T, off string) Spec { s := build(t, ""); s.Trace = nil; return s }
			ProveRoutes(t, without, Proof{Defence: evil, Routes: []string{readDoc}, Runs: []string{"x"}})
		})
		t.Run("not judged", func(t *testing.T) {
			Prove(t, func(t *testing.T, off string) Spec {
				s := build(t, "")
				if off != "" {
					s.Actors[0].Sees = "nothing"
				}
				return s
			}, evil)
		})
		t.Run("no Runs", func(t *testing.T) { ProveRoutes(t, build, Proof{Defence: evil, Routes: []string{readDoc}}) })
		t.Run("no route", func(t *testing.T) { ProveRoutes(t, build, Proof{Defence: evil, Routes: []string{"GET /" + evil}}) })
		t.Run("panics", func(t *testing.T) { Prove(t, func(*testing.T, string) Spec { panic(evil) }, evil) })
		t.Run("does not build", func(t *testing.T) {
			Prove(t, func(t *testing.T, off string) Spec {
				if off != "" {
					t.Error("EVIL")
				}
				return build(t, "")
			}, evil)
		})
	},
	"many times": func(t *testing.T) {
		r := &report{}
		r.add(finding{verdict: broken, id: foreignObject, title: strings.Repeat("a", 400)}, "", "", 0)
		t.Fail()
		for range 40 {
			summarize(t, t.Name(), r, slices.Repeat(r.brief(), 5)...)
		}
	},
}

func TestSummaryCase(t *testing.T) {
	if *summaryCase == "" {
		t.Skip("run by the tests of the summary")
	}
	summaryCases[*summaryCase](t)
}

// runCase returns the output of a case in a process of its own.
func runCase(t *testing.T, name string, env []string, args ...string) (out string, green bool) {
	t.Helper()
	cmd := exec.Command(os.Args[0], append([]string{"-test.run=^TestSummaryCase$", "-test.v", "-summary-case=" + name}, args...)...) // #nosec G204
	cmd.Env = env
	b, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "=== RUN   TestSummaryCase") || strings.Contains(string(b), "--- SKIP") {
		t.Fatalf("the case did not run:\n%s", b)
	}
	return string(b), err == nil
}

func TestSummary(t *testing.T) {
	for name, tt := range map[string]struct {
		want, not []string
	}{
		"broken": {[]string{
			"\n\n" + summaryTitle + "\n\n```text\nTestSummaryCase: 1 broken, 0 inconclusive, ",
			" checks held\npackage:   " + thisPackage + "\nrun again: go test -run '^TestSummaryCase$' " + thisPackage + "\n\nBROKEN  GHX-ACCESS-04  " + readDoc + ": somebody gets at an object of another user [CWE-639]\n  actors:   ",
			"  repeat:   " + readDoc + " as ", "\n```\n\n" + summaryEnd + "\n",
		}, []string{"INCONCLUSIVE", "more finding", "summary is full"}},
		"inconclusive": {[]string{"0 broken, ", "INCONCLUSIVE  the login of ", "  reason:   "}, []string{"BROKEN"}},
		"lists":        {[]string{"BROKEN  GHX-ACCESS-04", "1 of 4 routes left out"}, []string{"LEFT-OUT-REASON", "SKIP-REASON", "Not tried", "Not checked", "Skipped"}},
		"accepted":     {[]string{"1 accepted by an exception", "GHX-RULE-01", `"GET /more": access.Rule{},`}, []string{"ACCEPTED", openID}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			file := emptyFile(t)
			writeText(t, file, "written before\n")
			out, green := runCase(t, name, onGitHub(file))
			text := readText(t, file)
			if green || !strings.HasPrefix(text, "written before\n\n\n###") || strings.Count(text, summaryTitle) != 1 {
				t.Errorf("green: %v, the summary is\n%s", green, text)
			}
			for _, s := range tt.want {
				if !strings.Contains(text, s) {
					t.Errorf("missing %q in\n%s", s, text)
				}
			}
			for _, s := range tt.not {
				if strings.Contains(text, s) {
					t.Errorf("unexpected %q in\n%s", s, text)
				}
			}
			for _, s := range []string{"LEFT-OUT-REASON", "SKIP-REASON", "ACCEPTED-REASON"} { // the log has them all
				if slices.Contains(tt.not, s) && !strings.Contains(out, s) {
					t.Errorf("missing %q in the log", s)
				}
			}
		})
	}
}

// Nothing is written, and nothing changes, unless a test fails in GitHub Actions.
func TestSummaryOnlyThere(t *testing.T) {
	file := emptyFile(t)
	times := regexp.MustCompile(`\(\d+\.\d+s\)`)
	plainOut, _ := runCase(t, "broken", append(os.Environ(), "GITHUB_ACTIONS=", "GITHUB_STEP_SUMMARY="))
	for name, env := range map[string][]string{
		"another CI":    append(os.Environ(), "GITHUB_ACTIONS=", "GITHUB_STEP_SUMMARY="+file),
		"another value": append(os.Environ(), "GITHUB_ACTIONS=1", "GITHUB_STEP_SUMMARY="+file),
		"no file":       onGitHub(""),
	} {
		out, green := runCase(t, "broken", env)
		if text := readText(t, file); green || text != "" || times.ReplaceAllString(out, "") != times.ReplaceAllString(plainOut, "") {
			t.Errorf("%s: green: %v, summary %q, log\n%s", name, green, text, out)
		}
	}
	for _, name := range []string{"green", "caught", "caught without a test"} {
		if out, green := runCase(t, name, onGitHub(file)); !green || readText(t, file) != "" {
			t.Errorf("%s: green: %v, summary %q\n%s", name, green, readText(t, file), out)
		}
	}
	// The log is the same with a summary.
	if out, green := runCase(t, "broken", onGitHub(file)); green || readText(t, file) == "" || times.ReplaceAllString(out, "") != times.ReplaceAllString(plainOut, "") {
		t.Errorf("the log is\n%s\nwant\n%s", out, plainOut)
	}
}

// go test runs a green test again if a variable that it read has changed.
func TestSummaryKeepsTheCache(t *testing.T) {
	read := func(name string) string {
		t.Helper()
		log := filepath.Join(t.TempDir(), "log")
		runCase(t, name, onGitHub(emptyFile(t)), "-test.testlogfile="+log)
		return readText(t, log)
	}
	for _, name := range []string{"green", "caught"} {
		if text := read(name); !strings.HasPrefix(text, "# test log\n") || strings.Contains(text, "GITHUB_") {
			t.Errorf("%s: a green test read\n%s", name, text)
		}
	}
	if text := read("broken"); !strings.Contains(text, "getenv GITHUB_STEP_SUMMARY\n") { // so the log shows it
		t.Errorf("a test that failed read\n%s", text)
	}
}

// If the summary cannot be written, the log has one line more, and nothing else changes.
func TestSummaryNotWritten(t *testing.T) {
	dir := t.TempDir()
	full := filepath.Join(dir, "full")
	writeText(t, full, strings.Repeat("x", mostInSummary-leastRoom+1))
	files := map[string]string{"missing": filepath.Join(dir, "missing"), "a folder": dir, "full": full}
	if runtime.GOOS != "windows" && os.Getuid() != 0 {
		files["read-only"] = filepath.Join(dir, "read-only")
		writeText(t, files["read-only"], "")
		if err := os.Chmod(files["read-only"], 0o400); err != nil {
			t.Fatal(err)
		}
	}
	if mkfifo, err := exec.LookPath("mkfifo"); err == nil && runtime.GOOS != "windows" {
		files["a pipe"] = filepath.Join(dir, "pipe")
		if err := exec.Command(mkfifo, files["a pipe"]).Run(); err != nil { // #nosec G204
			t.Fatal(err)
		}
	}
	const line = "gohardenx: the summary of GitHub Actions does not show this failure: "
	for name, file := range files {
		out, green := runCase(t, "broken", onGitHub(file), "-test.timeout=60s")
		if green || strings.Count(out, line) != 1 || !strings.Contains(out, "BROKEN  GHX-ACCESS-04") || !strings.Contains(out, "the test went on") {
			t.Errorf("%s: green: %v\n%s", name, green, out)
		}
	}
	if _, err := os.Stat(files["missing"]); err == nil {
		t.Error("the missing file was created")
	}
	if n := len(readText(t, full)); n != mostInSummary-leastRoom+1 {
		t.Errorf("the full file has %d bytes now", n)
	}
}

// Tests of several packages write to the same file. No text may get between the lines of another.
func TestSummaryAtOnce(t *testing.T) {
	file := emptyFile(t)
	const processes, each = 4, 40
	var wait sync.WaitGroup
	for range processes {
		wait.Go(func() {
			cmd := exec.Command(os.Args[0], "-test.run=^TestSummaryCase$", "-summary-case=many times") // #nosec G204
			cmd.Env = onGitHub(file)
			if out, err := cmd.CombinedOutput(); err == nil || strings.Contains(string(out), "panic:") {
				t.Errorf("%v\n%s", err, out)
			}
		})
	}
	wait.Wait()
	text := readText(t, file)
	parts := strings.Split(text, "\n\n"+summaryTitle+"\n\n")
	if len(parts) != processes*each+1 || parts[0] != "" {
		t.Fatalf("%d parts, want %d", len(parts)-1, processes*each)
	}
	for i, p := range parts[1:] {
		if p != parts[1] {
			t.Fatalf("part %d is\n%s\nwant\n%s", i, p, parts[1])
		}
	}
}

// Tests of one process never pass the limit together, whatever they write at the same time.
func TestSummaryTogether(t *testing.T) {
	file := emptyFile(t)
	problems := slices.Repeat([]string{strings.Repeat("x", 1_000)}, 100)
	if n := len(section("a head", problems, mostInSummary)); n < mostOfTest*9/10 {
		t.Fatalf("a section has only %d bytes", n)
	}
	var wait sync.WaitGroup
	begin := make(chan struct{})
	for range 300 {
		wait.Go(func() {
			<-begin
			_ = addTo(file, func(room int) string { return section("a head", problems, room) })
		})
	}
	close(begin)
	wait.Wait()
	text := readText(t, file)
	if len(text) > mostInSummary || len(text) < mostInSummary-mostOfTest || strings.Count(text, "This summary is full") != 1 {
		t.Errorf("%d bytes, and the limit is %d", len(text), mostInSummary)
	}
	checkHarmless(t, text)
}

// GitHub drops a summary above 1 MiB. Processes do not wait for each other, so each of 16 may add a
// section after the file is full, as docs/threat-model.md says.
func TestSummaryBelowTheLimitOfGitHub(t *testing.T) {
	const github, packages = 1 << 20, 16
	if most := mostInSummary + packages*mostOfTest; most > github {
		t.Errorf("%d packages can write %d bytes, and GitHub takes %d", packages, most, github)
	}
}

func TestSummaryHead(t *testing.T) {
	r := &report{held: 3}
	tagged := []debug.BuildSetting{{Key: "-race", Value: "true"}, {Key: "-tags", Value: "integration,mysql"}}
	for name, tt := range map[string]struct {
		info *debug.BuildInfo
		want string
	}{
		"a package": {&debug.BuildInfo{Path: "example.test/bi/sub.test", Settings: tagged},
			"TestA/b: 0 broken, 0 inconclusive, 3 checks held\npackage:   example.test/bi/sub\nrun again: go test -tags 'integration,mysql' -run '^TestA$/^b$' example.test/bi/sub"},
		"its name ends with .test": {&debug.BuildInfo{Path: "example.test.test"},
			"TestA/b: 0 broken, 0 inconclusive, 3 checks held\npackage:   example.test\nrun again: go test -run '^TestA$/^b$' example.test"},
		"names of files": {&debug.BuildInfo{Path: "command-line-arguments.test"}, "TestA/b: 0 broken, 0 inconclusive, 3 checks held\nrun again: go test -run '^TestA$/^b$'"},
		"another path":   {&debug.BuildInfo{Path: "example.test/bi"}, "TestA/b: 0 broken, 0 inconclusive, 3 checks held\nrun again: go test -run '^TestA$/^b$'"},
		"nothing":        {nil, "TestA/b: 0 broken, 0 inconclusive, 3 checks held\nrun again: go test -run '^TestA$/^b$'"},
	} {
		if got := head(tt.info, "TestA/b", "TestA/b", r); got != tt.want {
			t.Errorf("%s: got\n%s\nwant\n%s", name, got, tt.want)
		}
	}
	// Not even here can a name make a line of its own.
	hostile := &debug.BuildInfo{Path: evil + ".test", Settings: []debug.BuildSetting{{Key: "-tags", Value: evil}}}
	got := head(hostile, evil, evil, r)
	if checkHarmless(t, section(got, nil, mostInSummary)); strings.Count(got, "\n") != 2 || len(got) > leastRoom/2 {
		t.Errorf("got\n%s", got)
	}
	// Whatever go says, there is room for it.
	long := strings.Repeat("a", 5_000)
	if n := len(head(&debug.BuildInfo{Path: long + ".test", Settings: []debug.BuildSetting{{Key: "-tags", Value: long}}}, long, long, r)); n > leastRoom/2 {
		t.Errorf("%d bytes", n)
	}
}

// outsideCode returns the lines of Markdown that are not in a fenced code block, as CommonMark
// says, and whether a block is still open at the end.
func outsideCode(text string) (outside []string, open bool) {
	fence := regexp.MustCompile("^ {0,3}(`{3,}|~{3,})(.*)$")
	last := ""
	for _, line := range strings.FieldsFunc(text, func(c rune) bool { return c == '\n' || c == '\r' }) {
		m := fence.FindStringSubmatch(line)
		switch {
		case last == "" && m != nil && (m[1][0] == '~' || !strings.Contains(m[2], "`")):
			last = m[1]
		case last == "":
			outside = append(outside, line)
		case m != nil && m[1][0] == last[0] && len(m[1]) >= len(last) && strings.TrimSpace(m[2]) == "":
			last = ""
		}
	}
	return outside, last != ""
}

func checkHarmless(t *testing.T, text string) {
	t.Helper()
	fixed := regexp.MustCompile(`^(` + regexp.QuoteMeta(summaryTitle) + `|` + regexp.QuoteMeta(summaryEnd) +
		`( 1 more finding is only there\.| \d+ more findings are only there\.)?( This summary is full: tests that fail after this one are only in the log\.)?)$`)
	outside, open := outsideCode(text)
	for _, line := range outside {
		if !fixed.MatchString(line) {
			t.Errorf("this line is outside of a code block: %q", line)
		}
	}
	if open || len(outside) == 0 {
		t.Errorf("open: %v, lines outside: %q", open, outside)
	}
	for _, c := range text {
		if c != '\n' && (c < ' ' || c == 0x7f || c == '\u202e' || c == '\u2028') {
			t.Errorf("the summary has the character %q", c)
			break
		}
	}
}

func TestSummaryHostileNames(t *testing.T) {
	for name, sections := range map[string]int{"evil": 2, "evil proofs": 11} {
		file := emptyFile(t)
		_, green := runCase(t, name, onGitHub(file))
		text := readText(t, file)
		if n := strings.Count(text, summaryTitle); green || n != sections || strings.Count(text, "EVIL") < sections {
			t.Errorf("%s: green: %v, %d sections", name, green, n)
		}
		if checkHarmless(t, text); t.Failed() {
			t.Logf("%s:\n%s", name, text)
		}
		// Each finding is one, and no name makes a line of its own.
		for line := range strings.SplitSeq(text, "\n") {
			if s := strings.TrimLeft(line, " "); strings.HasPrefix(s, "# EVIL") || strings.HasPrefix(s, "~~~") {
				t.Errorf("%s: a name made this line: %q", name, line)
			}
		}
	}
}

// No text of a finding makes a line of its own.
func TestSummaryHostileFinding(t *testing.T) {
	lines := func(name string) (int, string) {
		r := &report{}
		until := &finding{verdict: inconclusive, title: "a title", exception: &Exception{Reason: name, Until: "2020-01-01"}}
		r.findings = []*finding{until, {verdict: broken, id: foreignObject, route: name, title: name, evidence: name, repeat: name, inFile: name, news: name,
			actors: []string{name, name}, routes: []string{name, name}, list: []string{name, name}}}
		text := section(shortLine(name, mostInName), r.brief(), mostInSummary)
		return strings.Count(text, "\n"), text
	}
	want, _ := lines("x")
	got, text := lines(evil)
	if checkHarmless(t, text); got != want || strings.Count(text, "x ```") < 10 {
		t.Errorf("%d lines, want %d:\n%s", got, want, text)
	}
}

// Whatever a step has written before, the names stay in a code block.
func TestSummaryAfterOtherText(t *testing.T) {
	problems := []string{"BROKEN  " + evil, "```\nEVIL\n~~~\nEVIL\n   ```\nEVIL\n\t```\nEVIL"}
	text := section("EVIL", problems, mostInSummary)
	checkHarmless(t, text)
	for _, before := range []string{"no end of the line", "<details>", "<details>\n", "```\n", "````\n", "~~~\n", "~~~~ x\nmore", "- a list\n", "> quoted"} {
		outside, _ := outsideCode(before + text)
		for _, line := range outside {
			if strings.Contains(line, "EVIL") {
				t.Errorf("after %q, this is outside of a code block: %q", before, line)
			}
		}
		// An HTML element ends only at an empty line, and swallows a fence before that.
		if !strings.Contains(before+text, before+"\n\n") {
			t.Errorf("no empty line after %q", before)
		}
	}
}

func TestSummarySize(t *testing.T) {
	long := strings.Repeat("ű", 5_000)
	r := &report{}
	for i := range 300 {
		f := finding{verdict: inconclusive, route: fmt.Sprintf("GET /%03d", i) + long, title: long, evidence: long, repeat: long, inFile: long, news: long}
		if i >= 200 {
			f.verdict, f.id = broken, foreignObject
		}
		for j := range 50 {
			f.list, f.routes = append(f.list, fmt.Sprintf("line %02d", j)+long), append(f.routes, fmt.Sprintf("route %02d", j)+long)
			f.actors = append(f.actors, fmt.Sprintf("actor %02d", j)+long)
		}
		r.findings = append(r.findings, &f)
	}
	problems := r.brief()
	first := inBlock(problems[0])
	if len(problems) != 300 || !strings.HasPrefix(first, "BROKEN  "+foreignObject+"  GET /200") || len(first) > mostOfTest/2 {
		t.Fatalf("%d findings, and the first has %d bytes:\n%.300s", len(problems), len(first), first)
	}
	for _, s := range []string{"line 19", "    and 30 more\n", "actor 09", ", and 40 more\n", "route 09"} {
		if !strings.Contains(first, s) {
			t.Errorf("missing %q in\n%s", s, first)
		}
	}
	for _, s := range []string{"line 20", "actor 10", "route 10"} {
		if strings.Contains(first, s) {
			t.Errorf("unexpected %q", s)
		}
	}

	left := regexp.MustCompile(` (\d+) more findings? (?:is|are) only there\.`)
	count := func(text string) (shown int, more string) {
		if m := left.FindStringSubmatch(text); m != nil {
			more = m[1]
		}
		return strings.Count(text, "\nBROKEN  ") + strings.Count(text, "\nINCONCLUSIVE  "), more
	}
	text := section("a head", problems, mostInSummary)
	shown, more := count(text)
	if len(text) > mostOfTest || shown < 2 || more != fmt.Sprint(300-shown) || strings.Contains(text, "INCONCLUSIVE") || strings.Contains(text, "is full") {
		t.Errorf("%d bytes, %d shown, %q more", len(text), shown, more)
	}
	checkHarmless(t, text)
	if text := section("a head", problems[:1], mostInSummary); strings.Contains(text, "more finding") {
		t.Errorf("nothing was left out, but:\n%s", text[len(text)-300:])
	}

	// Near the end of the file, there is still the name of the test and the number of findings.
	for room := leastRoom; room < 3*leastRoom; room += 7 {
		text := section(shortLine(long, mostInName)+": "+r.counts()+"\nrun again: "+shortLine(long, mostInName), problems[:2], room)
		shown, more := count(text)
		if len(text) > room || more != map[int]string{0: "2", 1: "1", 2: ""}[shown] {
			t.Fatalf("room %d: %d bytes, %d shown, %q more", room, len(text), shown, more)
		}
		if next := room-len(text) >= leastRoom; next == strings.Contains(text, "This summary is full") {
			t.Fatalf("room %d, %d bytes: a next test fits: %v, but the text ends with\n%s", room, len(text), next, text[len(text)-200:])
		}
		checkHarmless(t, text)
	}

	// Many tests that fail never fill the file so far that GitHub refuses it.
	file := emptyFile(t)
	n := 0
	for ; n < 1_000; n++ {
		if err := addTo(file, func(room int) string { return section("a head", problems, room) }); err != nil {
			break
		}
	}
	all := readText(t, file)
	if n < 10 || n == 1_000 || len(all) > mostInSummary || strings.Count(all, "This summary is full") != 1 || !strings.HasSuffix(all, "are only in the log.\n") {
		t.Errorf("%d tests, %d bytes, ending with\n%.300s", n, len(all), all[max(0, len(all)-300):])
	}
	checkHarmless(t, all)
}

func TestShortLine(t *testing.T) {
	for in, want := range map[string]string{
		"a\nb\r\tc":           "a b  c",
		"\x1b[2J\x00\u202e":   `\u001b[2J\u0000\u202e`,
		"\xff\u200b":          "\ufffd" + `\u200b`,
		"GET /{id:\\d+}":      "GET /{id:\\d+}",
		"0123456789":          "0123456…",
		"ééééé":               "ééé…",
		"012345\u202e":        "012345…",
		"":                    "",
		"0123456\x00\x00\x00": "0123456…",
	} {
		if in != "0123456789" && in != "ééééé" && !strings.HasPrefix(in, "012345") {
			if got := shortLine(in, 100); got != want {
				t.Errorf("%q: got %q, want %q", in, got, want)
			}
			continue
		}
		if got := shortLine(in, 10); got != want || len(got) > 10 {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

func FuzzSummary(f *testing.F) {
	f.Add("TestA", evil, "```", 0)
	f.Add("```", "\n~~~", "   ```\n", 100_000)
	f.Fuzz(func(t *testing.T, name, route, problem string, size int) {
		r := &report{}
		r.add(finding{verdict: broken, id: foreignObject, route: route, title: "a title", evidence: problem, list: []string{route, problem}}, name, "", 200)
		room := leastRoom + min(max(size, 0), mostInSummary-leastRoom)
		text := section(shortLine(name, mostInName)+": "+r.counts(), append(r.brief(), problem), room)
		if len(text) > min(room, mostOfTest+200) {
			t.Errorf("%d bytes with room for %d", len(text), room)
		}
		checkHarmless(t, text)
	})
}

// No answer of the application, and no credential, gets into the summary.
func TestSummaryHasNoSecrets(t *testing.T) {
	const secret = "TOP-SECRET-4711"
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Secret", secret)
		if c, err := r.Cookie("session"); err == nil {
			_, _ = io.WriteString(w, strings.TrimPrefix(c.Value, secret))
		}
		_, _ = io.WriteString(w, secret)
	})
	actor := func(name string) Actor {
		return Actor{Name: name, Role: "user", Sees: "I am " + name, Login: func() (Auth, error) {
			return func(r *http.Request) error {
				r.AddCookie(&http.Cookie{Name: "session", Value: secret + "I am " + name})
				return nil
			}, nil
		}}
	}
	r := check(Spec{
		Target: Handler(h), LoginCheck: "GET /me", Actors: []Actor{actor("anna"), actor("ben")},
		Routes: []string{"GET /me", "POST /list"}, Rules: access.Rules{"GET /me": access.SignedIn, "POST /list": access.Roles("admin")},
		Requests: map[string]Request{"POST /list": {Shows: secret, Body: JSON(map[string]string{"password": secret})}},
	})
	text := section("a head: "+r.counts(), r.brief(), mostInSummary)
	if r.green() || !strings.Contains(text, "POST /list") || strings.Contains(text, secret) {
		t.Errorf("the summary is\n%s", text)
	}
}
