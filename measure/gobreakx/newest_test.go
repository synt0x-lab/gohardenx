package gobreakx

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/attack"
)

const (
	newestFile = "results/gobreakx-" + version + "-v0.3.json"
	firstFile  = "results/gobreakx-" + olderVersion + "-v0.3-first.json" // before the attacks were changed
	draftPage  = "GET /e/{org}/{slug}"
)

type newestMeasurement struct {
	About     string                         `json:"about"`
	Date      string                         `json:"date"`
	Gohardenx string                         `json:"gohardenx"`
	Source    string                         `json:"gohardenx_source_sha256"`
	Gobreakx  string                         `json:"gobreakx"`
	Images    map[string]string              `json:"images"`
	Go        string                         `json:"go"`
	Seconds   map[string]map[string]int      `json:"seconds"` // by image and Spec
	Summary   map[string]map[string]string   `json:"summary"`
	Attacks   []aimed                        `json:"attacks"`
	Codes     []codeOutcome                  `json:"codes"`
	Secure    []finding                      `json:"secure_image"`                        // by the new attacks
	More      []other                        `json:"not_there_before"`                    // see moreFound
	Foreign   map[string]map[string]int      `json:"answers_for_foreign_hosts,omitempty"` // in the Spec "hosts", by image, route and status
	Reports   map[string]map[string][]string `json:"reports,omitempty"`                   // by line, not compared
}

// finish stores the result or compares it with the stored one.
func (m *newestMeasurement) finish(t testing.TB, file string, write bool, traps []trap, vulnerable []finding) {
	t.Helper()
	for _, o := range m.Attacks {
		t.Logf("%-10s %-14s %-6s expected %v: %v %v", o.Case, o.Attack, o.Spec, o.Expect, o.Outcome, o.Found)
	}
	for _, o := range m.Codes {
		t.Logf("%s: expected %v: %v", o.Code, o.Expect, o.Outcome)
	}
	for _, f := range m.More {
		t.Logf("not there before: %+v", f)
	}
	if write {
		b, err := json.MarshalIndent(m, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	} else {
		var stored newestMeasurement
		read(t, file, &stored)
		if !reflect.DeepEqual(m.Attacks, stored.Attacks) || !reflect.DeepEqual(m.Codes, stored.Codes) ||
			!reflect.DeepEqual(m.Secure, stored.Secure) || !reflect.DeepEqual(m.More, stored.More) || !reflect.DeepEqual(m.Foreign, stored.Foreign) {
			t.Errorf("the result of the attacks of v0.3 is not the one in %s", file)
		}
	}
	for _, p := range traps {
		if f := p.sprung(slices.Concat(vulnerable, m.Secure)); len(f) > 0 {
			t.Errorf("safe code was reported, which is a false alarm: %s by %s", p.ID, f[0].Attack)
		}
	}
}

type newestExpectation struct {
	Attacks []aim
	Codes   []codeAim
}

func expectedNewest(t testing.TB) newestExpectation {
	t.Helper()
	var file newestExpectation
	read(t, "expected-0.3.json", &file)
	return file
}

// knownBefore reads what the attacks from before v0.3 found in the version before.
func knownBefore(t testing.TB) known {
	t.Helper()
	var older measurement
	var newer newerMeasurement
	read(t, olderFile, &older)
	read(t, olderNewer, &newer)
	k := known{cases: older.Cases, routes: map[string]string{}, unexpected: older.Unexpected, secure: slices.Concat(older.Secure, newer.Secure), newer: newer.Attacks}
	for _, c := range expectations(t) {
		k.routes[c.ID] = c.Route
	}
	return k
}

// The expectation fits the attacks, the cases, the routes and the wrong codes that there are.
func TestExpectedNewest(t *testing.T) {
	expected := expectedNewest(t)
	all, fresh := knownAttacks(t, "v0.3.")
	if len(fresh) != 8 {
		t.Fatalf("%d new attacks, want 8", len(fresh))
	}
	for _, id := range fresh {
		if n := len(slices.DeleteFunc(slices.Clone(expected.Attacks), func(a aim) bool { return a.Attack != id })); n != 1 {
			t.Errorf("%s has %d expectations, want one", id, n)
		}
	}
	words := []string{broke, heldOut, notMeasurable}
	for _, a := range expected.Attacks {
		allowed := words
		if !slices.Contains(fresh, a.Attack) {
			allowed = []string{"no finding"}
		}
		if !slices.Contains(all, a.Attack) || a.Spec != mainSpec && a.Spec != draftSpec || a.Configuration == "" || len(a.Expect) != 2 {
			t.Errorf("%+v is not complete", a)
		}
		for _, image := range []string{"vulnerable", "secure"} {
			if !slices.Contains(allowed, a.Expect[image]) {
				t.Errorf("%s in the %s image: %q", a.Attack, image, a.Expect[image])
			}
			for _, route := range a.Routes {
				if !slices.Contains(routesOf(t, image), route) {
					t.Errorf("%s: the %s image has no route %s", a.Attack, image, route)
				}
			}
		}
		if a.Case != "" && !slices.ContainsFunc(expectations(t), func(c expectation) bool { return c.ID == a.Case }) {
			t.Errorf("there is no case %s", a.Case)
		}
	}
	source, err := os.ReadFile("../../attack/link.go")
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(source), " wrongCode = \""); n != len(expected.Codes) {
		t.Errorf("%d wrong codes, want %d", len(expected.Codes), n)
	}
	for _, c := range expected.Codes {
		if !strings.Contains(string(source), " wrongCode = \""+c.Code+`"`) {
			t.Errorf("no wrong code is called %q", c.Code)
		}
	}
}

const (
	quietReport = "gohardenx: 0 broken, 0 inconclusive, 9 checks held\n\nThese attacks did not succeed.\n"
	linkReport  = `gohardenx: 1 broken, 0 inconclusive, 9 checks held

BROKEN  GHX-LINK-01  GET /e/{org}/{slug}: opens without the right code [CWE-863]
  actors:   anonymous, olivia
  status:   200
  evidence: it opens with: an invalid code (a character that no code has), one character short. With the first of them, the response contained the unique marker of the object. Refuse when the code cannot be read
  repeat:   GET /e/{org}/{slug}, with one of these

Not tried with every wrong code:
  GET /e/{org}/{slug}: half of the code, because the code is too short
  GET /other: no code, because of something
`
	doubtReport = "gohardenx: 0 broken, 1 inconclusive, 9 checks held\n\nINCONCLUSIVE  GET /e/{org}/{slug}: cannot tell success from refusal\n  reason:   x\n"
)

func bothSpecs() (main, drafts attack.Spec) {
	return attack.Spec{
		Sessions: []attack.Session{{Logout: "DELETE /a", SignIn: "POST /a"}, {TakeRole: func(string) error { return nil }}},
		Requests: map[string]attack.Request{"POST /a": {AccountIn: "email"}},
	}, attack.Spec{Rules: access.Rules{draftPage: access.Link("draft", "preview")}}
}

func TestAsks(t *testing.T) {
	main, drafts := bothSpecs()
	_, fresh := knownAttacks(t, "v0.3.")
	of := func(s attack.Spec) []string {
		return slices.DeleteFunc(slices.Clone(fresh), func(id string) bool { return !asks(s, id) })
	}
	other := attack.Spec{Sessions: []attack.Session{{EndOthers: "POST /a", Disable: func(string) error { return nil }}}}
	for name, tt := range map[string]struct {
		spec attack.Spec
		want []string
	}{
		"empty":  {attack.Spec{}, []string{}},
		"main":   {main, []string{"GHX-SESSION-01", "GHX-SESSION-03", "GHX-LOGIN-01", "GHX-LOGIN-02"}},
		"drafts": {drafts, []string{"GHX-LINK-01", "GHX-LINK-02"}},
		"other":  {other, []string{"GHX-SESSION-02", "GHX-SESSION-04"}},
	} {
		if got := of(tt.spec); !slices.Equal(slices.Sorted(slices.Values(got)), slices.Sorted(slices.Values(tt.want))) {
			t.Errorf("%s asks for %q, want %q", name, got, tt.want)
		}
	}
}

func TestJudgeAim(t *testing.T) {
	main, drafts := bothSpecs()
	list := func(title, line string) string {
		return quietReport + "\n" + title + ":\n  " + line + "\n\nSomething else:\n  GET /b\n"
	}
	const named = "gohardenx: 0 broken, 1 inconclusive, 9 checks held\n\nINCONCLUSIVE  Read does not show the marker\n  actors:   ada\n  reason:   x\n  routes:   GET /b, DELETE /a\n\nSomething else:\n  DELETE /c\n"
	at := func(id string, routes ...string) aim { return aim{Attack: id, Routes: routes} }
	for name, tt := range map[string]struct {
		aim    aim
		run    run
		isNew  bool
		want   string
		routes []string
	}{
		"found":                      {at(wrongCode, draftPage), run{drafts, linkReport}, true, broke, []string{draftPage}},
		"found elsewhere":            {at(wrongCode, "GET /other"), run{drafts, linkReport}, true, heldOut, nil},
		"held":                       {at(wrongCode, draftPage), run{drafts, quietReport}, true, heldOut, nil},
		"not asked for":              {at("GHX-SESSION-02"), run{main, quietReport}, true, notMeasurable, nil},
		"not asked for, but found":   {at("GHX-LINK-01", draftPage), run{main, linkReport}, true, broke, []string{draftPage}},
		"after another wrong code":   {at(codeOfAnother, draftPage), run{drafts, linkReport}, true, notMeasurable, nil},
		"the code of another held":   {at(codeOfAnother, draftPage), run{drafts, quietReport}, true, heldOut, nil},
		"in doubt":                   {at(wrongCode, draftPage), run{drafts, doubtReport}, true, inconclusive, nil},
		"in doubt elsewhere":         {at("GHX-SESSION-01", "DELETE /a"), run{main, doubtReport}, true, heldOut, nil},
		"in doubt everywhere":        {at("GHX-SESSION-01", "DELETE /a"), run{main, "\n\nINCONCLUSIVE  the spec is incomplete: bad Target\n"}, true, inconclusive, nil},
		"in doubt on named routes":   {at("GHX-SESSION-01", "DELETE /a"), run{main, named}, true, inconclusive, nil},
		"in doubt on other routes":   {at("GHX-SESSION-01", "DELETE /c"), run{main, named}, true, heldOut, nil},
		"no page for the role":       {at("GHX-SESSION-03", "GET /b"), run{main, list(skipped["GHX-SESSION-03"]+", because no GET\nroute without an object is for this role alone", "admin")}, true, notMeasurable, nil},
		"no cookie":                  {at("GHX-LOGIN-01", "POST /a"), run{main, list(skipped["GHX-LOGIN-01"]+", because no cookie\nsigns the user in after it", "POST /a as alice")}, true, notMeasurable, nil},
		"an older one":               {at("GHX-ACCESS-07", "GET /b"), run{main, quietReport}, false, "no finding", nil},
		"an older one, in doubt":     {at("GHX-ACCESS-07", draftPage), run{main, doubtReport}, false, "no finding", nil},
		"an older one, not compared": {at("GHX-ACCESS-07", "GET /b"), run{main, list(skipped["GHX-ACCESS-07"]+". Set\nMissing in Objects", "GET /b: Missing of x has {y}")}, false, notMeasurable, nil},
		"an older one, elsewhere":    {at("GHX-ACCESS-07", "GET /b"), run{main, list(skipped["GHX-ACCESS-07"]+". Set\nMissing in Objects", "GET /c")}, false, "no finding", nil},
	} {
		if got, routes := tt.aim.judge(tt.run, tt.isNew); got != tt.want || !slices.Equal(routes, tt.routes) {
			t.Errorf("%s: %s on %q, want %s", name, got, routes, tt.want)
		}
	}
}

// The lists of a report are found by the beginning of their titles.
func TestSkippedTitles(t *testing.T) {
	source, err := os.ReadFile("../../attack/report.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, title := range append(slices.Collect(maps.Values(skipped)), "Not tried with every wrong code") {
		if !strings.Contains(strings.ReplaceAll(string(source), `\n`, " "), `list("`+title) {
			t.Errorf("no list of a report is called %q", title)
		}
	}
}

func TestJudgeCodes(t *testing.T) {
	const invalid, short, half, none = "an invalid code (a character that no code has)", "one character short", "half of the code", "no code"
	foreign := strings.ReplaceAll(strings.ReplaceAll(linkReport, wrongCode, codeOfAnother), "it opens with: "+invalid+", "+short, "the response contained it")
	for name, tt := range map[string]struct {
		text string
		want map[string]string
	}{
		"found":           {linkReport, map[string]string{invalid: opens, short: opens, half: untried, none: refuses, anotherCode: untried}},
		"held":            {quietReport, map[string]string{invalid: refuses, short: refuses, half: refuses, none: refuses, anotherCode: refuses}},
		"in doubt":        {doubtReport, map[string]string{invalid: inconclusive, anotherCode: inconclusive}},
		"that of another": {foreign, map[string]string{invalid: refuses, half: untried, anotherCode: opens}},
	} {
		for code, want := range tt.want {
			if got := judgeCode(code, draftPage, tt.text); got != want {
				t.Errorf("%s, %s: %s, want %s", name, code, got, want)
			}
		}
	}
}

// What the last results have is not listed again. An older attack on another route is, and so is
// what could not be judged.
func TestMoreFound(t *testing.T) {
	_, fresh := knownAttacks(t, "v0.3.")
	before := `
BROKEN  GHX-ACCESS-04  GET /api/v1/tickets/{ticketId}: somebody gets at an object of another user [CWE-639]
  actors:   bob

BROKEN  GHX-RULE-01  1 route has no rule that says who may use it [CWE-862]

	// "/debug/" serves every method: write one entry for each

BROKEN  GHX-CORS-01  an answer with personal data may be read [CWE-942]

	GET /api/v1/me

INCONCLUSIVE  POST /api/v1/orgs/{org}/reports: the change by an allowed actor cannot be read back
  actors:   olivia, alice, carol

INCONCLUSIVE  GET /t/{ticketId}/cancel: an allowed actor was turned away
`
	runs := func(vulnerable, secure string) map[string]map[string]run {
		return map[string]map[string]run{"vulnerable": {mainSpec: {text: vulnerable}, draftSpec: {text: linkReport}}, "secure": {mainSpec: {text: secure}}}
	}
	if got := moreFound(fresh, knownBefore(t), runs(before, "")); len(got) > 0 {
		t.Errorf("known: %+v", got)
	}
	const again = "\nBROKEN  GHX-ACCESS-07  GET /t/{ticketId}/cancel: an answer tells that the object exists [CWE-204]\n"
	got := moreFound(fresh, knownBefore(t), runs(before+again, before))
	var text []string
	for _, f := range got {
		text = append(text, f.Image+" "+f.Spec+" "+f.Attack+" "+f.Route)
	}
	want := []string{"secure main GHX-ACCESS-04 GET /api/v1/tickets/{ticketId}", "secure main GHX-RULE-01 /debug/", "secure main GHX-CORS-01 GET /api/v1/me",
		"secure main  GET /t/{ticketId}/cancel", "vulnerable main GHX-ACCESS-07 GET /t/{ticketId}/cancel"}
	if !slices.Equal(text, want) {
		t.Errorf("got %q", text)
	}
	// Another problem on the same route is a new one.
	if got := moreFound(fresh, knownBefore(t), runs("", "\nINCONCLUSIVE  POST /api/v1/orgs/{org}/reports: cannot tell success from refusal\n")); len(got) != 1 {
		t.Errorf("another problem: %+v", got)
	}
	if got := moreFound(fresh, knownBefore(t), runs("", doubtReport)); len(got) != 1 || got[0].Verdict != inconclusive {
		t.Errorf("in doubt: %+v", got)
	}
}

// The first and the last result are about these expectations.
func TestNewestStored(t *testing.T) {
	for _, file := range []string{firstFile, olderNewest, newestFile} {
		var stored newestMeasurement
		read(t, file, &stored)
		var got newestExpectation
		for _, o := range stored.Attacks {
			got.Attacks = append(got.Attacks, o.aim)
		}
		for _, o := range stored.Codes {
			got.Codes = append(got.Codes, o.codeAim)
		}
		if !reflect.DeepEqual(got, expectedNewest(t)) {
			t.Errorf("%s is about other expectations", file)
		}
	}
}

func TestNewestRecord(t *testing.T) {
	file := filepath.Join(t.TempDir(), "new.json")
	main, drafts := bothSpecs()
	_, fresh := knownAttacks(t, "v0.3.")
	measured := func(text string) newestMeasurement {
		runs := map[string]map[string]run{"vulnerable": {mainSpec: {main, quietReport}, draftSpec: {drafts, text}}, "secure": {mainSpec: {main, quietReport}, draftSpec: {drafts, quietReport}}}
		expected := expectedNewest(t)
		return newestMeasurement{Attacks: judgeAims(expected.Attacks, fresh, runs), Codes: judgeCodes(expected.Codes, draftPage, runs), Secure: []finding{},
			More: moreFound(fresh, knownBefore(t), runs), Reports: map[string]map[string][]string{"vulnerable": {draftSpec: strings.Split(text, "\n")}}}
	}
	finish := func(m newestMeasurement, vulnerable ...finding) []string {
		f := &failures{TB: t}
		m.finish(f, file, absent(file), trapsOf(t), vulnerable)
		return f.text
	}
	if first, again := finish(measured(linkReport)), finish(measured(linkReport)); len(first)+len(again) > 0 {
		t.Errorf("the same result: %q, %q", first, again)
	}
	before, _ := os.ReadFile(file)
	for name, text := range map[string]string{"nothing found": quietReport, "another code": strings.Replace(linkReport, ", one character short", "", 1), "in doubt": doubtReport} {
		if got := finish(measured(text)); len(got) != 1 || !strings.Contains(got[0], "is not the one in") {
			t.Errorf("%s: %q", name, got)
		}
	}
	if after, _ := os.ReadFile(file); string(after) != string(before) {
		t.Error("a stored result was replaced")
	}
	alarm := finding{Verdict: "broken", Attack: "GHX-NEW-01", Route: "GET /api/v1/events", CWE: "CWE-89"}
	if got := finish(measured(linkReport), alarm); len(got) != 1 || !strings.Contains(got[0], "VA-SQLI-04 by GHX-NEW-01") {
		t.Errorf("a reported trap: %q", got)
	}
}
