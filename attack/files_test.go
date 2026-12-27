package attack

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/gohardenx/access"
)

const (
	snapFile = "testdata/permissions.json"
	baseFile = "testdata/baseline.json"
)

// inFolder runs the test in an empty folder, as somebody who is not CI.
func inFolder(t *testing.T) {
	t.Helper()
	t.Chdir(t.TempDir())
	t.Setenv("CI", "")
	t.Setenv(updateVar, "")
	onDay(t, "2026-12-24 12:00:00")
	forget(t)
}

// forget makes the next run look like another run of go test.
func forget(t *testing.T) {
	t.Helper()
	written.Lock()
	defer written.Unlock()
	clear(written.files)
}

func runFiles(t *testing.T, s Spec, update string) *report {
	t.Helper()
	t.Setenv(updateVar, update)
	forget(t)
	r := check(s)
	r.files(s, "TestSecurity")
	return r
}

func withFiles(a *proofApp) Spec {
	s := a.spec(nil)
	s.Snapshot, s.Baseline = snapFile, baseFile
	return s
}

func onlySnapshot(s Spec) Spec { s.Baseline = ""; return s }
func onlyBaseline(s Spec) Spec { s.Snapshot = ""; return s }

// everybodyReads and adminsRead have a hole in the owner check.
func everybodyReads() *proofApp { a := newProofApp(); a.mayRead = everyone; return a }
func adminsRead() *proofApp {
	a := newProofApp()
	a.mayRead = func(who, owner string) bool { return who == owner || who == "root" }
	return a
}

func readText(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name) // #nosec G304
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func writeText(t *testing.T, name, text string) {
	t.Helper()
	if err := errors.Join(os.MkdirAll(filepath.Dir(name), 0o700), os.WriteFile(name, []byte(text), 0o600)); err != nil {
		t.Fatal(err)
	}
}

// wantRed expects a red report with these texts.
func wantRed(t *testing.T, r *report, want ...string) {
	t.Helper()
	if r.green() {
		t.Error("the test is green")
	}
	wantText(t, r, want...)
}

func wantText(t *testing.T, r *report, want ...string) {
	t.Helper()
	for _, s := range want {
		if !strings.Contains(r.String(), s) {
			t.Errorf("missing %q in:\n%s", s, r)
		}
	}
}

func wantGreenFiles(t *testing.T, r *report, want ...string) {
	t.Helper()
	if !r.green() {
		t.Errorf("want green, got:\n%s", r)
	}
	wantText(t, r, want...)
}

const updateSnapshot, updateBaseline = updateVar + "=snapshot go test -run '^TestSecurity$' .", updateVar + "=baseline go test -run '^TestSecurity$' ."

func TestSnapshot(t *testing.T) {
	inFolder(t)
	good := func() Spec { return onlySnapshot(withFiles(newProofApp())) }
	wantRed(t, runFiles(t, good(), ""), "INCONCLUSIVE  the snapshot does not exist\n", "create it with "+updateSnapshot+" and read it line by line")
	if _, err := os.Stat("testdata"); err == nil {
		t.Error("a run without the variable wrote something")
	}
	wantRed(t, runFiles(t, good(), snapshotKind), "gohardenx: 0 broken, 1 inconclusive", "the snapshot was written\n",
		"read the difference in "+snapFile+", commit it, and run the test again without "+updateVar)
	first := readText(t, snapFile)
	wantGreenFiles(t, runFiles(t, good(), ""))
	wantGreenFiles(t, runFiles(t, good(), snapshotKind)) // nothing to write
	for range 10 {
		if s := good(); check(s).snapshot(s).String() != first {
			t.Fatal("the same application has another snapshot")
		}
	}
	if !json.Valid([]byte(first)) {
		t.Errorf("not JSON:\n%s", first)
	}

	// The rule and the code become wrong together. Without the snapshot, that is green.
	wrong := func() Spec {
		s := onlySnapshot(withFiles(adminsRead()))
		s.Rules[readDoc] = access.AnyOf(access.Owner("doc"), access.Roles("admin"))
		return s
	}
	wantGreen(t, wrong())
	r := runFiles(t, wrong(), "")
	wantRed(t, r, "INCONCLUSIVE  "+readDoc+": the permissions differ from the snapshot\n", "if this is wanted, run "+updateSnapshot+" and commit the change",
		"\t! root (admin), of another user: refused -> allowed\n\t- root (admin), own: allowed\n\t+ rule: role admin\n")
	if len(r.findings) != 1 {
		t.Errorf("other routes changed too:\n%s", r)
	}
	if readText(t, snapFile) != first {
		t.Error("a run without the variable changed the file")
	}

	// A red run shows no permissions to compare with, and is never written.
	wantRed(t, runFiles(t, onlySnapshot(withFiles(everybodyReads())), ""), "BROKEN  GHX-ACCESS-04", "Not compared, because of the findings above:\n  "+snapFile+"\n")
	wantRed(t, runFiles(t, onlySnapshot(withFiles(everybodyReads())), snapshotKind), "the snapshot was not written\n", "the run has findings, and only a green one")
	s := good()
	s.Rules[adminNow] = access.Roles("auditor") // whom no actor is
	wantRed(t, runFiles(t, s, snapshotKind), "INCONCLUSIVE", "the snapshot was not written\n")
	if readText(t, snapFile) != first {
		t.Error("a red run changed the file")
	}
	wantRed(t, runFiles(t, wrong(), snapshotKind), "the snapshot was written\n")
	wantGreenFiles(t, runFiles(t, wrong(), ""))
}

// What the snapshot says beside the permissions, and each way in which it can differ.
func TestSnapshotDifferences(t *testing.T) {
	inFolder(t)
	base := func() Spec { return onlySnapshot(withFiles(newProofApp())) }
	runFiles(t, base(), snapshotKind)
	leaveOut := func(s *Spec, reason string) {
		delete(s.Rules, adminNow)
		delete(s.Requests, adminNow)
		s.LeftOut = []LeftOut{{Routes: []string{adminNow}, Reason: reason}}
	}
	for name, tt := range map[string]struct {
		change func(*Spec)
		want   []string
	}{
		"a route is left out": {func(s *Spec) { leaveOut(s, "TestAdmin\ncovers it") }, []string{adminNow + ": the permissions differ", "\t+ left out: TestAdmin covers it\n", "\t- root (admin): allowed\n"}},
		"a route is gone": {func(s *Spec) {
			delete(s.Rules, adminNow)
			delete(s.Requests, adminNow)
			s.Routes = slices.DeleteFunc(slices.Clone(s.Routes), func(x string) bool { return x == adminNow })
		}, []string{adminNow + ": the snapshot has a route that is gone"}},
		"a new actor": {func(s *Spec) {
			zoe := s.Actors[1]
			zoe.Name, zoe.Sees, zoe.Login = "zoe", "I am zoe!", func() (Auth, error) {
				return func(r *http.Request) error { r.Header.Set("X-User", "zoe"); return nil }, nil
			}
			s.Actors = append(s.Actors, zoe)
		}, []string{"\t+ zoe (user): refused\n", "\t+ zoe (user), own: allowed\n"}},
		"another role":            {func(s *Spec) { s.Actors[1].Role = "guest" }, []string{"\t- ben (user): refused\n", "\t+ ben (guest): refused\n"}},
		"a skipped check":         {func(s *Spec) { s.SkipChecks["X-Content-Type-Options"] = "the proxy adds it" }, []string{"INCONCLUSIVE  SkipChecks differs from the snapshot\n", "\t+ skipped check X-Content-Type-Options: the proxy adds it\n"}},
		"another reason":          {func(s *Spec) { s.SkipChecks[Cookies] = "other" }, []string{"\t! skipped check cookies: same -> other\n"}},
		"a rule that Reveals":     {func(s *Spec) { s.Rules[readDoc] = access.Owner("doc").RevealsExistence() }, []string{"\t+ rule: others may learn that the object exists\n"}},
		"a rule with other words": {func(s *Spec) { s.Rules["GET /me"] = access.Roles("user", "admin") }, []string{"\t- rule: every signed-in user\n", "\t+ rule: role admin\n", "\t+ rule: role user\n"}},
	} {
		s := base()
		tt.change(&s)
		wantRed(t, runFiles(t, s, ""), tt.want...)
		if t.Failed() {
			t.Fatal(name)
		}
	}

	s := base()
	s.Routes = append(slices.Clone(s.Routes), "GET /new")
	s.LeftOut = []LeftOut{{Routes: []string{"GET /new"}, Reason: "later"}}
	wantRed(t, runFiles(t, s, ""), "GET /new: the snapshot does not have this route\n", "\t+ left out: later\n")

	// Something that no line of the difference can show.
	text := readText(t, snapFile)
	line := `      {"actor": "anna", "role": "user", "result": "allowed"},` + "\n"
	if !strings.Contains(text, line) {
		t.Fatalf("no such line in:\n%s", text)
	}
	writeText(t, snapFile, strings.Replace(text, line, line+line, 1))
	wantRed(t, runFiles(t, base(), ""), "the snapshot was changed by hand or written by another version")
	// Other line ends and another text in about are not a difference.
	writeText(t, snapFile, strings.ReplaceAll(strings.Replace(text, snapshotAbout, "Hello.", 1), "\n", "\r\n"))
	wantGreenFiles(t, runFiles(t, base(), ""))

	// What is accepted shows, also where there is no rule.
	hole := func() Spec {
		s := withFiles(adminsRead())
		delete(s.Rules, adminNow)
		delete(s.Requests, adminNow)
		return s
	}
	runFiles(t, hole(), baselineKind)
	wantRed(t, runFiles(t, hole(), snapshotKind), "the snapshot was written")
	for _, want := range []string{`{"route": "` + readDoc + `", "rule": ["owner of doc"], "accepted": ["GHX-ACCESS-04"], "access": [`,
		`{"actor": "root", "role": "admin", "object": "of another user", "result": "BROKEN: gets in"}`, `{"route": "` + adminNow + `", "accepted": ["GHX-RULE-01"], "access": []}`} {
		if text := readText(t, snapFile); !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	wantGreenFiles(t, runFiles(t, hole(), ""))
}

// A route that nobody may use, held and broken.
func TestSnapshotOfNobody(t *testing.T) {
	inFolder(t)
	spec := func(open bool) Spec {
		a := newTiny()
		a.HandleFunc("GET /old", func(w http.ResponseWriter, _ *http.Request) {
			if !open {
				w.WriteHeader(http.StatusGone)
				return
			}
			_, _ = io.WriteString(w, "old page")
		})
		s := a.spec()
		s.Routes = a.Routes()
		s.Rules["GET /old"], s.Requests["GET /old"] = access.Nobody, Request{Shows: "old page"}
		s.Snapshot, s.Baseline = snapFile, baseFile
		return s
	}
	for open, want := range map[bool]string{false: "refused", true: "BROKEN: gets in"} {
		if err := os.RemoveAll("testdata"); err != nil {
			t.Fatal(err)
		}
		runFiles(t, spec(open), baselineKind)
		runFiles(t, spec(open), snapshotKind)
		wantGreenFiles(t, runFiles(t, spec(open), ""))
		if text := readText(t, snapFile); strings.Count(text, `"result": "`+want+`"`) < 4 || !strings.Contains(text, `{"route": "GET /old", "rule": ["nobody"], `) {
			t.Errorf("open: %v\n%s", open, text)
		}
	}
}

// The words of a rule tell apart what is judged differently.
func TestRuleInWords(t *testing.T) {
	for want, rule := range map[string]access.Rule{
		"anyone": access.Public, "every signed-in user": access.SignedIn, "nobody": access.Nobody, "owner of doc": access.Owner("doc"),
		"role a; role b":                          access.Roles("b", "a"),
		"owner of doc with role a or b":           access.Owner("doc").WithRole("b", "a"),
		"owner of doc; {p} is id of project":      access.Owner("doc").Param("p", "project", "id"),
		"role a; works on doc":                    access.Roles("a").On("doc"),
		"every signed-in user; owner of doc":      access.AnyOf(access.SignedIn, access.Owner("doc")),
		"owner of doc with role a; works on file": access.Owner("doc").WithRole("a").On("file"),
	} {
		if got := strings.Join(inWords(rule), "; "); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestBaseline(t *testing.T) {
	inFolder(t)
	hole := func() Spec { return onlyBaseline(withFiles(everybodyReads())) }
	wantRed(t, runFiles(t, hole(), ""), "BROKEN  GHX-ACCESS-04  "+readDoc, "INCONCLUSIVE  the baseline does not exist\n", "create it with "+updateBaseline+"; it accepts what is broken now, for a year at most")
	wantRed(t, runFiles(t, hole(), baselineKind), "gohardenx: 0 broken, 1 inconclusive", "the baseline was written\n")
	want := `  "created": "2026-12-24",
  "until": "2027-12-24",
  "attacks": [
    "` + strings.Join(without(activeAttacks(), Spec{}.notTried()), "\",\n    \"") + `"
  ],
  "accepted": [
    {"finding": "GHX-ACCESS-04", "route": "GET /spaces/{space}/docs/{n}", "actors": ["anna", "ben", "root"]}
  ]
}
`
	first := readText(t, baseFile)
	if first != "{\n  \"about\": \""+baselineAbout+"\",\n  \"schema\": 1,\n"+want {
		t.Errorf("another file:\n%s", first)
	}
	wantGreenFiles(t, runFiles(t, hole(), ""), "gohardenx: 0 broken, 0 inconclusive, ", " checks held, 1 accepted by the baseline\n",
		"\nStill broken, and accepted by testdata/baseline.json until 2027-12-24:\n  GHX-ACCESS-04  "+readDoc+": somebody gets at an object of another user\n")
	wantGreenFiles(t, runFiles(t, hole(), baselineKind)) // nothing to write

	// A new finding is red, and an update does not accept it.
	more := func() Spec { a := everybodyReads(); a.mayWrite = everyone; return onlyBaseline(withFiles(a)) }
	for _, mode := range []string{"", baselineKind} {
		r := runFiles(t, more(), mode)
		wantRed(t, r, "gohardenx: 1 broken, 0 inconclusive", "BROKEN  GHX-ACCESS-04  "+writeDoc, "1 accepted by the baseline")
		if strings.Contains(r.String(), "only for") {
			t.Errorf("the hint is about another route:\n%s", r)
		}
	}
	if readText(t, baseFile) != first {
		t.Error("the baseline grew")
	}

	// Fewer actors, and then none.
	fewer := func() Spec { return onlyBaseline(withFiles(adminsRead())) }
	wantRed(t, runFiles(t, fewer(), ""), "gohardenx: 0 broken, 1 inconclusive", "the baseline lists what was not found any more\n", "run "+updateBaseline+" and commit the change, so that it cannot come back unnoticed",
		"\t! GHX-ACCESS-04  "+readDoc+" (anna, ben, root) -> root\n")
	wantRed(t, runFiles(t, fewer(), baselineKind), "the baseline was written")
	wantGreenFiles(t, runFiles(t, fewer(), ""))
	shorter := readText(t, baseFile)
	for _, mode := range []string{"", baselineKind} { // it was only for root
		wantRed(t, runFiles(t, hole(), mode), "gohardenx: 1 broken, 0 inconclusive", "  baseline: it has this only for root\n")
	}
	if readText(t, baseFile) != shorter {
		t.Error("the baseline has more actors again")
	}
	none := func() Spec { return onlyBaseline(withFiles(newProofApp())) }
	wantRed(t, runFiles(t, none(), ""), "gohardenx: 0 broken, 1 inconclusive", "\t- GHX-ACCESS-04  "+readDoc+" (root)\n")
	wantRed(t, runFiles(t, none(), baselineKind), "the baseline was written")
	wantGreenFiles(t, runFiles(t, none(), ""), "Nothing is left in this baseline. Remove Spec.Baseline and the file:\n  "+baseFile)
	wantRed(t, runFiles(t, hole(), baselineKind), "gohardenx: 1 broken, 0 inconclusive") // it does not come back
	onDay(t, "2028-01-31 00:00:00")
	wantGreenFiles(t, runFiles(t, none(), "")) // an empty list cannot expire
	wantRed(t, runFiles(t, hole(), baselineKind), "gohardenx: 1 broken, 0 inconclusive")
}

// An actor gets another name. The report leads to the entry with the old one.
func TestBaselineOtherActor(t *testing.T) {
	inFolder(t)
	runFiles(t, onlyBaseline(withFiles(adminsRead())), baselineKind)
	s := onlyBaseline(withFiles(adminsRead()))
	s.Actors[2].Name, s.Actors[2].User = "boss", "root"
	wantRed(t, runFiles(t, s, ""), "BROKEN  GHX-ACCESS-04  "+readDoc, "actors:   boss\n", "  baseline: it has this only for root\n", "\t- GHX-ACCESS-04  "+readDoc+" (root)\n")
}

// Whatever a version finds with an ID that the file knows, an update must not add it.
func TestBaselineOnlyShrinks(t *testing.T) {
	inFolder(t)
	all := activeAttacks()
	update := func(old baseline, findings ...finding) (*report, baseline) {
		writeText(t, baseFile, old.String())
		forget(t)
		r := &report{held: 1}
		for _, f := range findings {
			r.add(f, "anna", "", 200)
		}
		r.useBaseline(baseFile, true, "TestSecurity")
		var now baseline
		if err := readFile(baseFile, &now); err != nil {
			t.Fatal(err)
		}
		return r, now
	}
	for _, id := range all {
		f := proven(id, "GET /a")
		if id == routeNoRule {
			f = noRules([]string{"GET /a"}, []string{`"GET /a": access.Rule{},`})
		}
		old := baseline{baselineAbout, 1, "2026-12-01", "2027-06-01", all, nil}
		if r, now := update(old, f); r.green() || r.count(broken) != 1 || now.String() != old.String() {
			t.Errorf("%s was accepted, or the file changed:\n%s\n%s", id, r, now)
		}
		old.Attacks = without(all, []string{id}) // an older version wrote it
		r, now := update(old, f, proven(foreignObject, "GET /b"))
		if want := 1; id != foreignObject && r.count(broken) != want || len(now.Accepted) == 0 || slices.ContainsFunc(now.Accepted, func(e baselineEntry) bool { return e.Finding != id }) {
			t.Errorf("%s is new and must be accepted alone:\n%s\n%s", id, r, now)
		}
		if now.Created != old.Created || now.Until != old.Until || !slices.Equal(now.Attacks, all) {
			t.Errorf("the update changed the date, or did not note the attack:\n%s", now)
		}
		// Even if it finds nothing, the update is asked for, and then the door is shut.
		writeText(t, baseFile, old.String())
		quiet := &report{held: 1}
		quiet.useBaseline(baseFile, false, "TestSecurity")
		wantRed(t, quiet, "there are attacks that the baseline does not know\n", "this version of gohardenx is newer than the file, or the Spec asks for more than before", "run "+updateBaseline+" and commit the change; only this time", "\t"+id+"\n")
		_, now = update(old)
		if r, again := update(now, f); r.count(broken) != 1 || len(again.Accepted) != 0 {
			t.Errorf("%s could be accepted later:\n%s", id, again)
		}
	}
}

func TestBaselineDates(t *testing.T) {
	inFolder(t)
	entry := []baselineEntry{{Finding: foreignObject, Route: readDoc, Actors: []string{"root"}}}
	run := func(created, until string) *report {
		writeText(t, baseFile, baseline{baselineAbout, 1, created, until, activeAttacks(), entry}.String())
		return runFiles(t, onlyBaseline(withFiles(adminsRead())), "")
	}
	const long, future = "until is more than a year after created", "created is in the future"
	const expired = "the baseline has expired\n  reason:   it was valid until "
	for _, tt := range []struct{ now, created, until, wrong string }{
		{"2026-12-24 00:00:00", "2026-12-24", "2027-12-24", ""},
		{"2026-12-24 23:59:59", "2026-12-25", "2027-12-24", future},
		{"2026-12-24 12:00:00", "2026-12-24", "2027-12-25", long},
		{"2026-12-24 12:00:00", "2020-01-01", "2099-01-01", long},
		{"2027-12-24 23:59:59", "2026-12-24", "2027-12-24", ""}, // the last day
		{"2027-12-25 00:00:00", "2026-12-24", "2027-12-24", expired + "2027-12-24, and accepts nothing any more"},
		{"2026-12-24 12:00:00", "2026-12-24", "2026-12-23", expired + "2026-12-23"},
		// A year after February 29 is March 1.
		{"2028-02-29 12:00:00", "2028-02-29", "2029-03-01", ""},
		{"2029-03-01 23:59:59", "2028-02-29", "2029-03-01", ""},
		{"2029-03-02 00:00:00", "2028-02-29", "2029-03-01", expired},
		{"2028-02-29 12:00:00", "2028-02-29", "2029-03-02", long},
		{"2028-02-28 12:00:00", "2027-02-28", "2028-02-29", long},
		{"2026-12-24 12:00:00", "2026-02-29", "2026-12-31", "created and until must be dates"},
		{"2026-12-24 12:00:00", "2026-12-24", "", "created and until must be dates"},
		{"2026-12-24 12:00:00", "24.12.2026", "2027-12-24", "created and until must be dates"},
	} {
		onDay(t, tt.now)
		r := run(tt.created, tt.until)
		if tt.wrong == "" {
			wantGreenFiles(t, r)
		} else {
			wantRed(t, r, "gohardenx: 1 broken, 1 inconclusive", tt.wrong) // and it accepts nothing
		}
		if t.Failed() {
			t.Fatalf("%+v", tt)
		}
	}
	// An expired file cannot be updated into a valid one.
	onDay(t, "2028-01-01 00:00:00")
	run("2026-12-24", "2027-12-24")
	old := readText(t, baseFile)
	wantRed(t, runFiles(t, onlyBaseline(withFiles(adminsRead())), baselineKind), "gohardenx: 1 broken, 1 inconclusive", expired)
	if readText(t, baseFile) != old {
		t.Error("the expired file changed")
	}

	// The days are those of UTC, wherever somebody works.
	for _, tt := range []struct {
		hours   int
		created string
	}{{14, "2026-12-24"}, {-12, "2026-12-24"}, {0, "2026-12-24"}} {
		zone := time.FixedZone("", tt.hours*3600)
		today = func() time.Time { return time.Date(2026, 12, 24, 23, 30, 0, 0, time.UTC).In(zone) }
		if err := os.Remove(baseFile); err != nil {
			t.Fatal(err)
		}
		runFiles(t, onlyBaseline(withFiles(adminsRead())), baselineKind)
		if text := readText(t, baseFile); !strings.Contains(text, `"created": "`+tt.created+`"`) {
			t.Errorf("UTC%+d: %s", tt.hours, text)
		}
		wantGreenFiles(t, runFiles(t, onlyBaseline(withFiles(adminsRead())), ""))
	}
	onDay(t, "2028-02-29 10:00:00")
	if err := os.Remove(baseFile); err != nil {
		t.Fatal(err)
	}
	runFiles(t, onlyBaseline(withFiles(adminsRead())), baselineKind)
	if !strings.Contains(readText(t, baseFile), `"until": "2029-03-01"`) {
		t.Error(readText(t, baseFile))
	}
	wantGreenFiles(t, runFiles(t, onlyBaseline(withFiles(adminsRead())), ""))
}

// A repaired hole changes both files. First the baseline, then the snapshot.
func TestBothFiles(t *testing.T) {
	inFolder(t)
	for i, app := range []func() *proofApp{everybodyReads, newProofApp} {
		wantRed(t, runFiles(t, withFiles(app()), ""))
		wantRed(t, runFiles(t, withFiles(app()), snapshotKind), "the snapshot was not written")
		wantRed(t, runFiles(t, withFiles(app()), baselineKind), "the baseline was written",
			[]string{"the snapshot does not exist", "Not compared, because of the findings above:\n  " + snapFile}[i])
		wantRed(t, runFiles(t, withFiles(app()), snapshotKind), "the snapshot was written")
		wantGreenFiles(t, runFiles(t, withFiles(app()), ""))
	}
}

// If something could not be judged, a finding may only be hidden.
func TestBaselineUnclear(t *testing.T) {
	inFolder(t)
	runFiles(t, onlyBaseline(withFiles(everybodyReads())), baselineKind)
	first := readText(t, baseFile)
	s := onlyBaseline(withFiles(newProofApp()))
	s.Rules[adminNow] = access.Roles("auditor") // whom no actor is
	wantRed(t, runFiles(t, s, ""), "gohardenx: 0 broken, 1 inconclusive", "Not compared, because of the findings above:\n  "+baseFile)
	wantRed(t, runFiles(t, s, baselineKind), "the baseline was not written\n", "may hide a finding")
	if readText(t, baseFile) != first {
		t.Error("the file changed")
	}
	if err := os.Remove(baseFile); err != nil {
		t.Fatal(err)
	}
	wantRed(t, runFiles(t, s, baselineKind), "the baseline was not written\n")
	if _, err := os.Stat(baseFile); err == nil {
		t.Error("the file was created")
	}
}

// Routes without a rule are one finding for a person, and one for each in the file.
func TestBaselineNoRule(t *testing.T) {
	inFolder(t)
	app := func(left ...string) Spec {
		s := onlyBaseline(withFiles(newProofApp()))
		for _, route := range left {
			delete(s.Rules, route)
			delete(s.Requests, route)
		}
		return s
	}
	wantRed(t, runFiles(t, app(adminNow, writeDoc), ""), "BROKEN  GHX-RULE-01  2 routes have no rule")
	runFiles(t, app(adminNow), baselineKind)
	wantGreenFiles(t, runFiles(t, app(adminNow), ""), "  GHX-RULE-01  "+adminNow+": ")
	r := runFiles(t, app(adminNow, writeDoc), "")
	wantRed(t, r, "BROKEN  GHX-RULE-01  1 route has no rule", "\t\""+writeDoc+"\": access.Rule{},\n", "1 accepted by the baseline")
	if strings.Contains(r.String(), "\t\""+adminNow) {
		t.Errorf("the accepted route is in the list:\n%s", r)
	}
	wantRed(t, runFiles(t, app(), ""), "\t- GHX-RULE-01  "+adminNow+"\n")
	// Without a baseline, the report is the same as without the split.
	s := app(adminNow, writeDoc)
	plain := check(s).String()
	r = check(s)
	r.splitNoRule()
	r.joinNoRule()
	if r.String() != plain {
		t.Errorf("got\n%s\nwant\n%s", r, plain)
	}
}

// The reason in an Exception is worth more than a line in the baseline.
func TestBaselineAndException(t *testing.T) {
	inFolder(t)
	spec := func(until string) Spec {
		s := onlyBaseline(withFiles(adminsRead()))
		s.Exceptions = []Exception{{Route: readDoc, Finding: foreignObject, Actors: []string{"root"}, Reason: "ticket 412", Until: until}}
		return s
	}
	runFiles(t, onlyBaseline(withFiles(adminsRead())), baselineKind)
	wantRed(t, runFiles(t, spec("2027-01-31"), ""), "gohardenx: 0 broken, 1 inconclusive", "1 accepted by an exception", "\t- GHX-ACCESS-04  "+readDoc+" (root)\n")
	wantRed(t, runFiles(t, spec("2026-12-01"), ""), "gohardenx: 1 broken, 1 inconclusive", "  expired:  2026-12-01\n")
	runFiles(t, spec("2027-01-31"), baselineKind)
	wantGreenFiles(t, runFiles(t, spec("2027-01-31"), ""))
	if err := os.Remove(baseFile); err != nil {
		t.Fatal(err)
	}
	wantRed(t, runFiles(t, spec("2026-12-01"), baselineKind), "gohardenx: 1 broken, 1 inconclusive", "  expired:  2026-12-01\n")
	if strings.Contains(readText(t, baseFile), readDoc) {
		t.Error("the baseline accepted what an expired Exception is about")
	}
	// No Exception accepts what the files are for.
	s := spec("2027-01-31")
	s.Exceptions = append(s.Exceptions, Exception{Route: writeDoc, Finding: "the permissions differ from the snapshot", Reason: "x", Until: "2027-01-31"})
	s.Snapshot = snapFile
	wantRed(t, runFiles(t, s, ""), "an exception is not needed")
}

func TestFileProblems(t *testing.T) {
	inFolder(t)
	runFiles(t, onlyBaseline(withFiles(everybodyReads())), baselineKind)
	base := readText(t, baseFile)
	runFiles(t, withFiles(everybodyReads()), snapshotKind)
	snap := readText(t, snapFile)
	both := func() Spec { return withFiles(everybodyReads()) }
	wantGreenFiles(t, runFiles(t, both(), ""))
	replaced := func(text, old, now string) string {
		if strings.Count(text, old) == 0 {
			t.Fatalf("no %q in:\n%s", old, text)
		}
		return strings.Replace(text, old, now, 1)
	}
	for _, tt := range []struct{ name, text, want string }{
		{snapFile, "", "line 1 is not valid JSON"},
		{baseFile, "", "line 1 is not valid JSON"},
		{baseFile, "[]", "it is not a file of gohardenx"},
		{snapFile, "null", "it has schema 0, and"},
		{snapFile, replaced(snap, `"schema": 1`, `"schema": 2`), "it has schema 2, and this version of gohardenx knows 1; use the version that wrote it, or delete the file and create it again"},
		{baseFile, replaced(base, `"schema": 1`, `"schema": 2`), "it has schema 2, and"},
		{baseFile, replaced(base, "  \"accepted\"", "<<<<<<< HEAD\n  \"accepted\""), fmt.Sprintf("line %d is not valid JSON; if a merge left marks there", 1+strings.Count(base[:strings.Index(base, `  "accepted"`)], "\n"))},
		{snapFile, snap + "x", "is not valid JSON"},
		{snapFile, replaced(snap, `"schema"`, `"extra": 1, "schema"`), "a field is unknown or has the wrong type"},
		{baseFile, replaced(base, `"until": "2027-12-24"`, `"until": 3`), "a field is unknown or has the wrong type"},
		{baseFile, replaced(base, `"GHX-ACCESS-01"`, `"GHX-FUTURE-01"`), "attacks has an ID that this version of gohardenx does not know: GHX-FUTURE-01"},
		{baseFile, replaced(base, `"finding": "GHX-ACCESS-04"`, `"finding": "GHX-ACCESS-99"`), "accepted has a finding that is not in attacks: GHX-ACCESS-99"},
		{snapFile, strings.Repeat(" ", mostBytes) + snap, "it is larger than 16 MiB"},
	} {
		writeText(t, snapFile, snap)
		writeText(t, baseFile, base)
		writeText(t, tt.name, tt.text)
		kind := map[string]string{snapFile: "the snapshot cannot be read", baseFile: "the baseline cannot be read"}[tt.name]
		for _, mode := range []string{"", snapshotKind, baselineKind} {
			r := runFiles(t, both(), mode)
			wantRed(t, r)
			if readText(t, tt.name) != tt.text {
				t.Errorf("%s: a file that cannot be read was replaced", tt.want)
			}
			if mode == "" {
				wantText(t, r, "INCONCLUSIVE  "+kind+"\n  reason:   "+tt.name+": ", tt.want)
			}
		}
		if tt.name == baseFile {
			wantText(t, runFiles(t, both(), ""), "gohardenx: 1 broken, 1 inconclusive")
		}
	}
	writeText(t, snapFile, "{")
	wantRed(t, runFiles(t, both(), snapshotKind))
	writeText(t, snapFile, snap)
	writeText(t, baseFile, base)

	for _, name := range []string{"../x.json", "/tmp/x.json", "x.txt", "testdata/../../x.json", "."} {
		s := both()
		s.Snapshot = name
		wantRed(t, runFiles(t, s, snapshotKind), "Spec.Snapshot is not usable")
		s = both()
		s.Baseline = name
		wantRed(t, runFiles(t, s, baselineKind), "Spec.Baseline is not usable", "such as testdata/baseline.json")
	}
	s := both()
	s.Baseline = "testdata/./permissions.json"
	wantRed(t, runFiles(t, s, ""), "are the same file")
}

func TestUpdateVariable(t *testing.T) {
	inFolder(t)
	good := func() Spec { return onlySnapshot(withFiles(newProofApp())) }
	for _, bad := range []string{"yes", "1", "true", "all", "Snapshot"} {
		wantRed(t, runFiles(t, good(), bad), updateVar+" has an unknown value")
		wantGreenFiles(t, runFiles(t, newProofApp().spec(nil), bad)) // nothing to do with this Spec
	}
	for value, ci := range map[string]bool{"true": true, "1": true, "yes": true, "woodpecker": true, "": false, "0": false, "false": false, "False": false, "no": false} {
		if err := os.RemoveAll("testdata"); err != nil {
			t.Fatal(err)
		}
		t.Setenv("CI", value)
		r := runFiles(t, good(), snapshotKind)
		wantRed(t, r) // without the variable CI, it is red because it wrote
		_, err := os.Stat(snapFile)
		if (err != nil) != ci || strings.Contains(r.String(), updateVar+" is set in CI") != ci {
			t.Errorf("CI=%q: %v\n%s", value, err, r)
		}
		if ci {
			t.Setenv("CI", "")
			runFiles(t, good(), snapshotKind)
			t.Setenv("CI", value)
			wantRed(t, runFiles(t, good(), snapshotKind), "is set in CI") // also if nothing differs
		}
		wantGreenFiles(t, runFiles(t, good(), ""))
	}
}

func TestSharedFile(t *testing.T) {
	inFolder(t)
	t.Setenv(updateVar, snapshotKind)
	run := func(s Spec) *report {
		r := check(s)
		r.files(s, "TestOther")
		return r
	}
	same, other := onlySnapshot(withFiles(newProofApp())), onlySnapshot(withFiles(newProofApp()))
	delete(other.Rules, adminNow)
	delete(other.Requests, adminNow)
	other.LeftOut = []LeftOut{{Routes: []string{adminNow}, Reason: "later"}}
	wantRed(t, run(same), "the snapshot was written")
	wantGreenFiles(t, run(same)) // go test -count=2, or Run and Prove
	wantRed(t, run(other), "the snapshot could not be written", "another test wrote something else into the same file; each Spec needs a file of its own")
	t.Setenv(updateVar, "")
	wantGreenFiles(t, run(same))
	wantRed(t, run(other), "the permissions differ from the snapshot")
}

func TestCannotWrite(t *testing.T) {
	inFolder(t)
	writeText(t, "testdata", "not a folder")
	if err := replaceFile(snapFile, "text", (*os.File).WriteString); err == nil || readText(t, "testdata") != "not a folder" {
		t.Errorf("a file in place of the folder: %v", err)
	}
	if err := os.Remove("testdata"); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		t.Skip("the rest needs a folder without the right to write, and Chmod cannot take it away on Windows")
	}
	if os.Getuid() == 0 {
		t.Skip("root may write everywhere")
	}
	if err := os.Mkdir("testdata", 0o500); err != nil { // #nosec G301
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod("testdata", 0o700) }) // #nosec G302
	wantRed(t, runFiles(t, onlySnapshot(withFiles(newProofApp())), snapshotKind), "the snapshot could not be written\n", "permission denied")
	wantRed(t, runFiles(t, onlyBaseline(withFiles(newProofApp())), baselineKind), "the baseline could not be written\n")
}

// TestWriter is run in processes of its own by the two tests below.
func TestWriter(t *testing.T) {
	text := os.Getenv("GHX_TEST_TEXT")
	switch os.Getenv("GHX_TEST_WRITER") {
	case "many":
		for range 20 {
			if err := replaceFile("x.json", text, (*os.File).WriteString); err != nil {
				t.Fatal(err)
			}
		}
	case "half":
		_ = replaceFile("x.json", text, func(f *os.File, s string) (int, error) {
			_, _ = f.WriteString(s[:len(s)/2])
			fmt.Println("half")
			select {} // until it is killed
		})
	default:
		t.Skip("run by other tests")
	}
}

func writer(kind, text string) *exec.Cmd {
	cmd := exec.Command(os.Args[0], "-test.run=^TestWriter$") // #nosec G204
	cmd.Env = append(os.Environ(), "GHX_TEST_WRITER="+kind, "GHX_TEST_TEXT="+text)
	return cmd
}

func TestInterruptedWrite(t *testing.T) {
	inFolder(t)
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	writeText(t, "x.json", "old")
	broken := errors.New("disk full")
	err = replaceFile("x.json", "new text", func(f *os.File, s string) (int, error) { n, _ := f.WriteString(s[:3]); return n, broken })
	if left, _ := filepath.Glob(".gohardenx-*"); !errors.Is(err, broken) || len(left) > 0 || readText(t, "x.json") != "old" {
		t.Errorf("%v, left %v, text %q", err, left, readText(t, "x.json"))
	}

	cmd := writer("half", strings.Repeat("new text ", 1000))
	cmd.Dir = wd
	out, err := cmd.StdoutPipe()
	if err == nil {
		err = cmd.Start()
	}
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.ReadFull(out, make([]byte, len("half\n")))
	if err2 := cmd.Process.Kill(); err != nil || err2 != nil {
		t.Fatal(err, err2)
	}
	_ = cmd.Wait()
	if left, _ := filepath.Glob(".gohardenx-*"); len(left) != 1 || readText(t, "x.json") != "old" {
		t.Errorf("killed: left %v, text %q", left, readText(t, "x.json"))
	}
	if err := replaceFile("x.json", "new", (*os.File).WriteString); err != nil || readText(t, "x.json") != "new" {
		t.Errorf("the next run: %v", err)
	}
}

func TestWritingAtOnce(t *testing.T) {
	inFolder(t)
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	texts := make([]string, 4)
	running := make([]*exec.Cmd, len(texts))
	for i := range texts {
		texts[i] = strings.Repeat(fmt.Sprint(i), 5000)
		running[i] = writer("many", texts[i])
		running[i].Dir = wd
		if err := running[i].Start(); err != nil {
			t.Fatal(err)
		}
	}
	for _, cmd := range running {
		if b, err := os.ReadFile("x.json"); err == nil && !slices.Contains(texts, string(b)) {
			t.Error("the file was incomplete")
		}
		if err := cmd.Wait(); err != nil {
			t.Error(err)
		}
	}
	if left, _ := filepath.Glob(".gohardenx-*"); len(left) > 0 || !slices.Contains(texts, readText(t, "x.json")) {
		t.Errorf("left %v", left)
	}
}

// Nothing that an application or a login keeps secret gets into a file.
func TestNoSecretsInFiles(t *testing.T) {
	inFolder(t)
	const secret = "s3cr3t"
	app := everybodyReads()
	s := withFiles(app)
	s.SkipChecks = map[string]string{Headers: "later", NoStore: "later", Cookies: "later"}
	var sent strings.Builder // everything that went over the wire, to be sure that it is really used
	s.Target = Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintln(&sent, r.URL, r.Header)
		http.SetCookie(w, &http.Cookie{Name: secret + "cookie", Value: secret})
		w.Header().Set("X-Request-Id", secret)
		app.ServeHTTP(w, r)
	}))
	for i := range s.Actors {
		name, login := s.Actors[i].Name, s.Actors[i].Login
		s.Actors[i].Login = func() (Auth, error) {
			auth, err := login()
			return func(r *http.Request) error { r.Header.Set("X-"+secret, name+secret); return auth(r) }, err
		}
	}
	doc := s.Objects["doc"]
	doc.Missing = Params{"n": secret, Tail: "nobody/0"}
	var markers []string
	create := doc.New
	doc.New = func(owner, marker string) (Params, error) {
		markers = append(markers, marker)
		p, err := create(owner, marker)
		return p, err
	}
	s.Objects["doc"] = doc
	s.Requests[writeDoc] = Request{Body: JSON(map[string]string{"text": Marker, "note": secret})}
	runFiles(t, s, baselineKind)
	runFiles(t, s, snapshotKind)
	wantGreenFiles(t, runFiles(t, s, ""))
	if len(markers) == 0 || !strings.Contains(sent.String(), secret) {
		t.Fatal("the secrets were not used")
	}
	for _, name := range []string{snapFile, baseFile} {
		text := readText(t, name)
		for _, bad := range slices.Concat(markers, []string{secret, "I am ", "administration", "X-User", "localhost"}) {
			if strings.Contains(text, bad) {
				t.Errorf("%s has %q:\n%s", name, bad, text)
			}
		}
	}
}

// Text of a file cannot add a line to the report, or color it.
func TestHostileFiles(t *testing.T) {
	inFolder(t)
	const evil = "x\n--- PASS: TestSecurity (0.00s)\nPASS\x1b[32m\u202e\r\u2028"
	s := withFiles(newProofApp())
	runFiles(t, onlyBaseline(s), baselineKind)
	runFiles(t, s, snapshotKind)
	var snap snapshot
	var base baseline
	if err := errors.Join(readFile(snapFile, &snap), readFile(baseFile, &base)); err != nil {
		t.Fatal(err)
	}
	snap.Skipped = []skippedCheck{{evil, evil}}
	snap.LeftOut = []leftOutRoutes{{evil, []string{evil, "GET /me"}}}
	snap.Routes[0].Rule, snap.Routes[0].Accepted = []string{evil}, []string{evil}
	snap.Routes[0].Access[0] = userAccess{evil, evil, evil, evil}
	snap.Routes = append(snap.Routes, routeAccess{Route: evil})
	writeText(t, snapFile, snap.String())
	if text := snap.String(); strings.ContainsAny(text, "\x1b\u202e\r\u2028") || strings.Contains(text, "\n---") {
		t.Errorf("the file itself has the characters:\n%q", text)
	}
	safe := func(r *report) {
		t.Helper()
		wantRed(t, r)
		if text := r.String(); strings.ContainsAny(text, "\x1b\u202e\r\u2028") || strings.Contains(text, "\n---") || strings.Contains(text, "\nPASS") {
			t.Errorf("the report was changed by a file:\n%q", text)
		}
	}
	safe(runFiles(t, onlySnapshot(s), ""))
	base.Accepted = []baselineEntry{{Finding: foreignObject, Route: evil, Actors: []string{evil}}, {Finding: foreignObject, Route: readDoc, Actors: []string{evil}}}
	writeText(t, baseFile, base.String())
	safe(runFiles(t, onlyBaseline(s), ""))
	safe(runFiles(t, onlyBaseline(withFiles(adminsRead())), ""))
	base.Attacks = append(base.Attacks, evil)
	writeText(t, baseFile, base.String())
	safe(runFiles(t, onlyBaseline(s), ""))
	if got := fromFile(strings.Repeat("é", 300)); len([]rune(got)) != 201 {
		t.Errorf("not shortened: %d", len([]rune(got)))
	}
}

func FuzzFiles(f *testing.F) {
	f.Add([]byte(`{"schema":1,"created":"2026-12-24","until":"2027-12-24","attacks":["GHX-ACCESS-04"],"accepted":[{"finding":"GHX-ACCESS-04","route":"GET /a","actors":["x\n"]}]}`))
	f.Add([]byte(`{"schema":1,"skipped_checks":[{"check":"a","reason":"\u001b"}],"left_out":[{"reason":"r","routes":["GET /b","GET /b"]}],"routes":[{"route":"\n","rule":["x"],"access":[{"actor":"a","result":"allowed"},{"actor":"a","result":"allowed"}]}]}`))
	f.Add([]byte("{\"schema\":1}\n<<<<<<< HEAD"))
	f.Fuzz(func(t *testing.T, b []byte) {
		check := func(r *report) {
			for line := range strings.Lines(r.String()) {
				line = strings.TrimSuffix(line, "\n")
				if strings.HasPrefix(line, "---") || strings.HasPrefix(line, "PASS") || strings.ContainsAny(line, "\x1b\r\u202e\u2028") {
					t.Errorf("a line of the report came from the file: %q", line)
				}
			}
		}
		var s snapshot
		if err := parseFile(b, &s); err == nil {
			r := &report{held: 1}
			r.compareSnapshot(s, snapshot{Schema: 1}, "TestSecurity")
			r.compareSnapshot(snapshot{Schema: 1}, s, "TestSecurity")
			check(r)
			var again snapshot
			if err := parseFile([]byte(s.String()), &again); err != nil || again.String() != s.String() {
				t.Errorf("%v: %q became %q", err, s, again)
			}
		} else if strings.Contains(err.Error(), "\n") {
			t.Errorf("the error has more lines: %q", err)
		}
		var l baseline
		if parseFile(b, &l) == nil {
			_ = l.expired()
			r := &report{held: 1}
			r.aboutFile("x", l.invalid(), nil)
			one := proven(foreignObject, "GET /a")
			one.actors = []string{"anna"}
			r.findings = append(r.findings, &one)
			_, stale, _ := r.acceptOld(l.Accepted)
			r.aboutFile("y", "", stale)
			check(r)
			var again baseline
			if err := parseFile([]byte(l.String()), &again); err != nil || again.String() != l.String() {
				t.Errorf("%v: %q became %q", err, l, again)
			}
		}
	})
}

// The command must work when it is copied into a shell, whatever the name of the test is.
func TestUpdateCommand(t *testing.T) {
	for name, want := range map[string]string{
		"TestSecurity":            updateSnapshot,
		"TestA/my_app/it's_(new)": updateVar + `=snapshot go test -run '^TestA$/^my_app$/^it'\''s_\(new\)$' .`,
		"TestA/$HOME`x`#01":       updateVar + "=snapshot go test -run '^TestA$/^\\$HOME`x`#01$' .",
	} {
		if got := updateCommand(snapshotKind, name); got != want {
			t.Errorf("got  %s\nwant %s", got, want)
		}
	}
}

// Prove and ProveRoutes with a baseline: what it accepts is no proof, in either of them.
func TestProveWithBaseline(t *testing.T) {
	if os.Getenv("GHX_TEST_PROVE") != "" {
		t.Skip("this is the inner run")
	}
	inFolder(t)
	runFiles(t, onlyBaseline(withFiles(adminsRead())), baselineKind)
	rootOnly := readText(t, baseFile)
	runFiles(t, onlyBaseline(withFiles(adminsRead())), baselineKind)
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	run := func(kind, file string, want ...string) {
		t.Helper()
		writeText(t, baseFile, file)
		cmd := exec.Command(os.Args[0], "-test.run=^TestProveInner$", "-test.v") // #nosec G204
		cmd.Dir = wd
		cmd.Env = append(os.Environ(), "GHX_TEST_PROVE="+kind, updateVar+"=")
		out, _ := cmd.CombinedOutput()
		for _, s := range want {
			if !strings.Contains(unindented(out), s) {
				t.Errorf("%s: missing %q in:\n%s", kind, s, out)
			}
		}
	}
	const accepts = "attacks succeed only where an exception or the baseline accepts them anyway"
	for _, kind := range []string{"Prove", "ProveRoutes"} {
		run(kind+" wider", rootOnly, "1 accepted by the baseline", "GUARDED  owner: without it, these are broken\n", "--- PASS: TestProveInner")
		// The build of the weaker application forgets the baseline. It counts all the same.
		run(kind+" same", rootOnly, "1 accepted by the baseline", "UNPROVEN  owner: "+accepts, "--- FAIL: TestProveInner")
		run(kind+" forgets", rootOnly, "UNPROVEN  owner: "+accepts, "--- FAIL: TestProveInner")
		run(kind+" gone", rootOnly, "UNPROVEN  the complete application is not green", "the baseline lists what was not found any more", "TestProveInner$/^complete$")
	}
}

func TestProveInner(t *testing.T) {
	kind, mode, ok := strings.Cut(os.Getenv("GHX_TEST_PROVE"), " ")
	if !ok {
		t.Skip("run by TestProveWithBaseline")
	}
	onDay(t, "2026-12-24 12:00:00")
	build := func(_ *testing.T, off string) Spec {
		a := adminsRead()
		switch {
		case mode == "gone":
			a = newProofApp()
		case off != "" && mode == "wider":
			a = everybodyReads()
		}
		s := onlyBaseline(withFiles(a))
		if off != "" && mode == "forgets" {
			s.Baseline = ""
		}
		return s
	}
	if kind == "Prove" {
		Prove(t, build, "owner")
		return
	}
	ProveRoutes(t, build, withReasons(t, build, Proof{Defence: "owner", Routes: []string{readDoc}})...)
}
