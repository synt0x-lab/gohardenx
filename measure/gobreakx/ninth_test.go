package gobreakx

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const ninthFile = "results/gobreakx-" + version + "-v0.9.json"

type ninthExpectation struct {
	Gobreakx string `json:"gobreakx"`
	Before   struct {
		Source string `json:"gohardenx_source_sha256"`
	} `json:"before"`
	Attacks []ninthAim                   `json:"attacks"`
	Summary map[string]map[string]string `json:"summary"`
	Beside  struct {
		Vulnerable []spot `json:"vulnerable"`
		Secure     []spot `json:"secure"`
	} `json:"also_found"`
}

type ninthMeasurement struct {
	About     string                         `json:"about"`
	Date      string                         `json:"date"`
	Gohardenx string                         `json:"gohardenx"`
	Source    string                         `json:"gohardenx_source_sha256"`
	Gobreakx  string                         `json:"gobreakx"`
	Images    map[string]string              `json:"images"`
	Go        string                         `json:"go"`
	Seconds   map[string]map[string]int      `json:"seconds"` // by image and Spec
	Summary   map[string]map[string]string   `json:"summary"`
	Attacks   []ninthOutcome                 `json:"attacks"`
	Beside    map[string][]spot              `json:"also_found"` // by image
	Reports   map[string]map[string][]string `json:"reports"`    // by line, not compared
}

func expectedNinth(t testing.TB) ninthExpectation {
	t.Helper()
	var file ninthExpectation
	read(t, "expected-0.9.json", &file)
	return file
}

// concludeNinth judges the reports of the new Specs, and stores the result or compares it with the stored one. A false
// alarm makes the test fail, and is stored all the same.
func concludeNinth(t testing.TB, m measurement, texts map[string]map[string]string, seconds map[string]map[string]int, file string, write bool) {
	t.Helper()
	aims := expectedNinth(t).Attacks
	n := ninthMeasurement{
		About: "What the attacks that are new in v0.9 find in gobreakx, compared with expected-0.9.json. " + m.About,
		Date:  m.Date, Gohardenx: m.Gohardenx, Source: m.Source, Gobreakx: m.Gobreakx, Images: m.Images, Go: m.Go,
		Seconds: seconds, Summary: map[string]map[string]string{}, Beside: map[string][]spot{}, Reports: map[string]map[string][]string{},
	}
	for image, bySpec := range texts {
		n.Summary[image], n.Reports[image], n.Beside[image] = map[string]string{}, map[string][]string{}, besideNinth(aims, bySpec)
		for spec, text := range bySpec {
			n.Summary[image][spec], _, _ = strings.Cut(strings.TrimPrefix(text, "gohardenx: "), "\n")
			n.Reports[image][spec] = strings.Split(text, "\n")
		}
	}
	for _, a := range aims {
		o := ninthOutcome{a, map[string]string{}}
		for image, bySpec := range texts {
			o.Outcome[image] = a.judge(bySpec[a.Spec])
		}
		n.Attacks = append(n.Attacks, o)
		t.Logf("%-11s %-11s expected %v: %v", a.Case, a.Attack, a.Expect, o.Outcome)
	}
	if write {
		b, err := json.MarshalIndent(n, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	} else {
		var stored ninthMeasurement
		read(t, file, &stored)
		if !reflect.DeepEqual(n.Attacks, stored.Attacks) || !reflect.DeepEqual(n.Beside, stored.Beside) {
			t.Errorf("the result of the attacks of v0.9 is not the one in %s", file)
		}
	}
	for _, o := range n.Attacks {
		for image, want := range o.Expect {
			if want == heldOut && o.Outcome[image] == broke {
				t.Errorf("safe code was reported, which is a false alarm: %s by %s in the %s image", o.Case, o.Attack, image)
			}
		}
	}
}

// The expectation fits the attacks, the cases, the routes and the traps that there are.
func TestExpectedNinth(t *testing.T) {
	expected := expectedNinth(t)
	all, _ := knownAttacks(t, "v0.9.")
	cases := map[string]expectation{}
	for _, c := range expectations(t) {
		cases[c.ID] = c
	}
	seen := map[string]bool{}
	for _, a := range expected.Attacks {
		c, ok := cases[a.Case]
		if !ok || seen[a.Case] || !slices.Contains(all, a.Attack) || a.About == "" || a.Configuration == "" || a.Spec != raceSpec && a.Spec != logSpec {
			t.Errorf("%+v does not fit", a)
		}
		seen[a.Case] = true
		want := map[string]string{"vulnerable": broke, "secure": heldOut}
		if c.Trap {
			want["vulnerable"] = heldOut
		}
		if !reflect.DeepEqual(a.Expect, want) {
			t.Errorf("%s: expected %v, want %v", a.Case, a.Expect, want)
		}
		for image := range want {
			if !slices.Contains(routesOf(t, image), a.Route) {
				t.Errorf("%s: the %s image has no route %s", a.Case, image, a.Route)
			}
		}
	}
	if len(seen) != 4 || expected.Gobreakx != version || len(expected.Before.Source) != 64 || len(expected.Summary) != 2 {
		t.Errorf("the file is not complete: %+v", expected)
	}
	source, err := os.ReadFile("../../attack/report.go")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(source), "%d requests", "20 requests")
	for _, title := range []string{raceHeld, logLooked} {
		if !strings.Contains(text, title) {
			t.Errorf("no list of a report is called %q", title)
		}
	}
}

// expected-0.9.json says what v0.9 finds. This compares it with the stored results. So it needs no Docker. TestExpectedOfV08
// does the same for everything else.
func TestExpectedOfV09(t *testing.T) {
	expected := expectedNinth(t)
	if absent(ninthFile) || absent(newestFile) {
		t.Skip(ninthFile + ": not measured yet")
	}
	var ninth ninthMeasurement
	var stored newestMeasurement
	read(t, ninthFile, &ninth)
	read(t, newestFile, &stored)
	if stored.Source == expected.Before.Source || stored.Source != ninth.Source {
		t.Errorf("%s and %s are not from one measurement of v0.9", newestFile, ninthFile)
	}
	for image, bySpec := range expected.Summary {
		for spec, want := range bySpec {
			got := stored.Summary[image][spec]
			if spec == raceSpec || spec == logSpec {
				got = ninth.Summary[image][spec]
			}
			if !strings.HasPrefix(got, want+",") && got != want {
				t.Errorf("%s, %s: %q, want %q", image, spec, got, want)
			}
		}
		if now, before := heldIn(t, stored.Summary[image][mainSpec]), map[string]int{"vulnerable": 712, "secure": 719}[image]; now <= before {
			t.Errorf("%s: %d checks held, want more than %d", image, now, before)
		}
	}
	if len(ninth.Attacks) != len(expected.Attacks) {
		t.Fatalf("%d attacks, want %d", len(ninth.Attacks), len(expected.Attacks))
	}
	for i, a := range expected.Attacks {
		if o := ninth.Attacks[i]; !reflect.DeepEqual(o.ninthAim, a) || !reflect.DeepEqual(o.Outcome, a.Expect) {
			t.Errorf("%s: %v, want %v", a.Case, o.Outcome, a.Expect)
		}
	}
	if !slices.Equal(ninth.Beside["vulnerable"], expected.Beside.Vulnerable) || !slices.Equal(ninth.Beside["secure"], expected.Beside.Secure) {
		t.Errorf("also found: %v, want %+v", ninth.Beside, expected.Beside)
	}
}

func heldIn(t *testing.T, summary string) int {
	t.Helper()
	m := regexp.MustCompile(`, ([0-9]+) checks held`).FindStringSubmatch(summary)
	n := 0
	if m == nil {
		t.Fatalf("no number in %q", summary)
	}
	if _, err := fmt.Sscan(m[1], &n); err != nil {
		t.Fatal(err)
	}
	return n
}

const (
	buyOne   = "POST /a/{id}"
	oversold = `gohardenx: 1 broken, 0 inconclusive, 9 checks held

BROKEN  GHX-RACE-01  POST /a/{id}: a limit does not hold for requests at the same moment [CWE-362]
  actors:   anna, ben
  evidence: more than 3 took effect, when 20 requests came at the same moment
  note:     Count said 20 in round 1. The answers were 201: 20
`
	leaked = `gohardenx: 1 broken, 0 inconclusive, 9 checks held

BROKEN  GHX-LOG-01  POST /a/{id}: a secret is in the log [CWE-532]
  evidence: the log has the cookie session, which an attack sent or got

Looked for these in the log, whole and in the usual forms. A part of one, and other
places such as a file or another service, were not looked at:
  cookie session
`
)

func TestJudgeNinth(t *testing.T) {
	limits := func(lines ...string) string {
		return quietReport + "\n" + raceHeld + ". If there is\nless time between the check and the write, it can still happen:\n  " + strings.Join(lines, "\n  ") + "\n"
	}
	race := func(most string) ninthAim {
		return ninthAim{Attack: "GHX-RACE-01", Spec: raceSpec, Route: buyOne, About: "at most " + most}
	}
	log := ninthAim{Attack: "GHX-LOG-01", Spec: logSpec, Route: buyOne, About: "cookie session"}
	doubt := "\nINCONCLUSIVE  POST /a/{id}: too few rounds of requests at the same moment say something\n"
	for name, tt := range map[string]struct {
		aim  ninthAim
		text string
		want string
	}{
		"found":                     {race("3"), oversold, broke},
		"the other limit, no word":  {race("1"), oversold, untried},
		"the other limit held":      {race("1"), oversold + "\n" + limits(buyOne+", at most 1"), heldOut},
		"both limits":               {race("1"), oversold + "\n" + strings.Replace(oversold[strings.Index(oversold, "BROKEN"):], "more than 3", "more than 1", 1), broke},
		"held":                      {race("3"), limits(buyOne + ", at most 3"), heldOut},
		"held with fewer":           {race("3"), limits(buyOne + ", at most 3 (in one round, only 18 of the 20 requests came so far)"), heldOut},
		"another route held":        {race("3"), limits("POST /b, at most 3"), untried},
		"a longer number held":      {race("1"), limits(buyOne + ", at most 10"), untried},
		"silence":                   {race("3"), quietReport, untried},
		"in doubt":                  {race("3"), quietReport + doubt, inconclusive},
		"the other limit in doubt":  {race("3"), oversold + doubt, broke},
		"in the log":                {log, leaked, broke},
		"another secret in the log": {log, strings.Replace(leaked, "log has the cookie session,", "log has the password,", 1), heldOut},
		"not in the log":            {log, quietReport + leaked[strings.Index(leaked, "\nLooked"):], heldOut},
		"no log":                    {log, quietReport, untried},
		"nothing was written":       {log, quietReport + "\nINCONCLUSIVE  POST /a/{id}: nothing was written to the log\n", inconclusive},
	} {
		if got := tt.aim.judge(tt.text); got != tt.want {
			t.Errorf("%s: %s, want %s", name, got, tt.want)
		}
	}
}

// A result is stored once and then compared. A false alarm fails in both cases.
func TestConcludeNinth(t *testing.T) {
	expected := expectedNinth(t).Attacks
	report := func(image, spec string, alarm bool) string {
		out, held := "gohardenx: some\n", ""
		for _, a := range expected {
			switch {
			case a.Spec != spec:
			case spec == logSpec && a.Expect[image] == broke:
				out += "\nBROKEN  GHX-LOG-01  " + a.Route + ": x\n  evidence: the log has the " + a.About + ", x\n"
			case spec == logSpec:
				held += "\n" + logLooked + ":\n  " + a.About + "\n"
			case a.Expect[image] == broke || alarm && a.Case == "VA-RACE-03":
				out += "\nBROKEN  GHX-RACE-01  " + a.Route + ": x\n  evidence: " + strings.Replace(a.About, "at most", "more than", 1) + " took effect, x\n"
			default:
				held += "\n" + raceHeld + ":\n  " + a.Route + ", " + a.About + "\n"
			}
		}
		return out + held
	}
	file := filepath.Join(t.TempDir(), "ninth")
	conclude := func(alarm, write bool) []string {
		texts := map[string]map[string]string{}
		for _, image := range []string{"vulnerable", "secure"} {
			texts[image] = map[string]string{raceSpec: joined(report(image, raceSpec, alarm)), logSpec: report(image, logSpec, false)}
		}
		f := &failures{TB: t}
		concludeNinth(f, measurement{Source: "x"}, texts, nil, file, write)
		return f.text
	}
	if first, again := conclude(false, true), conclude(false, false); len(first)+len(again) > 0 {
		t.Fatalf("as expected: %q, %q", first, again)
	}
	if got := conclude(true, false); len(got) != 3 || !strings.Contains(got[0], "is not the one in") || !strings.Contains(got[1], "false alarm: VA-RACE-03") {
		t.Errorf("a trap was reported: %q", got)
	}
	if got := conclude(true, true); len(got) != 2 {
		t.Errorf("a trap was reported in the first run: %q", got)
	}
	var stored ninthMeasurement
	if read(t, file, &stored); stored.Attacks[3].Outcome["secure"] != broke || stored.Attacks[1].Outcome["vulnerable"] != broke || stored.Source != "x" {
		t.Errorf("the bad result was not stored: %+v", stored.Attacks)
	}
}

// joined puts the lines of a list that has several limits under one title, as a report does.
func joined(text string) string {
	title := "\n" + raceHeld + ":\n"
	first, rest, ok := strings.Cut(text, title)
	if !ok {
		return text
	}
	return first + title + strings.ReplaceAll(rest, title, "")
}

func TestBesideNinth(t *testing.T) {
	aims := []ninthAim{{Attack: "GHX-RACE-01", Spec: raceSpec, Route: buyOne}, {Attack: "GHX-LOG-01", Spec: logSpec, Route: "GET /b"}}
	got := besideNinth(aims, map[string]string{raceSpec: oversold + "\nINCONCLUSIVE  GET /c: x\n", logSpec: leaked})
	if want := []spot{{logSpec, "GHX-LOG-01", buyOne}}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
