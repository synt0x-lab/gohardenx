package gobreakx

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const newerFile = "results/gobreakx-" + version + "-v0.2.json"

type newerMeasurement struct {
	About     string            `json:"about"`
	Date      string            `json:"date"`
	Gohardenx string            `json:"gohardenx"`
	Source    string            `json:"gohardenx_source_sha256"`
	Gobreakx  string            `json:"gobreakx"`
	Images    map[string]string `json:"images"`
	Go        string            `json:"go"`
	Seconds   map[string]int    `json:"seconds"`
	Summary   map[string]string `json:"summary"`
	Attacks   []newerOutcome    `json:"new_attacks"`
	Secure    []finding         `json:"secure_image"` // by the new attacks
}

// finish stores the result or compares it with the stored one.
func (m *newerMeasurement) finish(t testing.TB, file string, write bool, traps []trap, vulnerable []finding) {
	t.Helper()
	for _, o := range m.Attacks {
		t.Logf("%-11s %-15s expected %s: %s %q", o.Case, o.Attack, o.Expect, o.Outcome, o.Routes)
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
		var stored newerMeasurement
		read(t, file, &stored)
		if !reflect.DeepEqual(m.Attacks, stored.Attacks) || !reflect.DeepEqual(m.Secure, stored.Secure) {
			t.Errorf("the result of the new attacks is not the one in %s", file)
		}
	}
	for _, p := range traps {
		if f := p.sprung(slices.Concat(vulnerable, m.Secure)); len(f) > 0 {
			t.Errorf("safe code was reported, which is a false alarm: %s by %s", p.ID, f[0].Attack)
		}
	}
}

// absent makes sure that -write never replaces a result. A new one needs a new name.
func absent(file string) bool {
	_, err := os.Stat(file)
	return errors.Is(err, fs.ErrNotExist)
}

func read(t testing.TB, file string, into any) {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, into); err != nil {
		t.Fatal(file, err)
	}
}

func expectedNewer(t testing.TB) []newer {
	t.Helper()
	var file struct {
		Vulnerable []newer `json:"vulnerable"`
	}
	read(t, "expected-0.2.json", &file)
	return file.Vulnerable
}

// knownAttacks returns the IDs of the attacks, and those that are new in a version, such as "v0.2.".
func knownAttacks(t testing.TB, version string) (all, fresh []string) {
	t.Helper()
	var file struct {
		Attacks []struct{ ID, Since string } `json:"attacks"`
	}
	read(t, "../../attack/attacks.json", &file)
	for _, a := range file.Attacks {
		all = append(all, a.ID)
		if strings.HasPrefix(a.Since, version) {
			fresh = append(fresh, a.ID)
		}
	}
	return all, fresh
}

// Every attack that is new in v0.2 has an expectation, and no older one has.
func TestExpectedNewer(t *testing.T) {
	expected := expectedNewer(t)
	all, fresh := knownAttacks(t, "v0.2.")
	if len(fresh) == 0 {
		t.Fatal("no attack is new")
	}
	for _, id := range all {
		if got := slices.ContainsFunc(expected, func(n newer) bool { return n.Attack == id }); got != slices.Contains(fresh, id) {
			t.Errorf("%s: expectation %v", id, got)
		}
	}
	var stored measurement
	read(t, resultFile, &stored)
	for _, c := range stored.Cases {
		for _, id := range c.Attacks {
			if slices.Contains(fresh, id) {
				t.Errorf("%s: the older result has the new attack %s", c.ID, id)
			}
		}
	}
}

func TestJudgeNewer(t *testing.T) {
	expected := []newer{{Case: "VA-CORS-01", Attack: "GHX-CORS-01", Expect: "found"}, {Attack: "GHX-REDIRECT-01", Expect: "no finding"}, {Attack: "GHX-LATER-01"},
		{Attack: "GHX-MASS-01", Configuration: "Request.Extra"}, {Attack: "GHX-BODY-01", Expect: "not measurable", Configuration: "none"}}
	at := func(id, route string) finding { return finding{Verdict: "broken", Attack: id, Route: route} }
	all := []finding{at("GHX-CORS-01", "GET /b"), at("GHX-ACCESS-04", "GET /a"), at("GHX-CORS-01", "GET /a"), at("GHX-CORS-01", "GET /both"), at("GHX-MASS-01", "PATCH /a"), {Verdict: "inconclusive", Route: "GET /a"}}
	older, fresh := apart([]string{"GHX-CORS-01", "GHX-REDIRECT-01", "GHX-LATER-01", "GHX-MASS-01"}, all)
	if len(older) != 2 || len(fresh) != 4 {
		t.Fatalf("older %v, new %v", older, fresh)
	}
	got := judgeNewer(expected, []string{"GHX-CORS-01", "GHX-REDIRECT-01", "GHX-MASS-01", "GHX-BODY-01"}, fresh, []finding{at("GHX-CORS-01", "GET /both"), at("GHX-REDIRECT-01", "GET /a")})
	want := []newerOutcome{{expected[0], "found", []string{"GET /a", "GET /b"}}, {expected[1], "no finding", nil}, {expected[2], notYet, nil},
		{expected[3], foundAsTold, []string{"PATCH /a"}}, {expected[4], notMeasurable, nil}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v", got)
	}
}

// The stored result is about these expectations, and nothing in it was reported in the secure image.
func TestNewerStored(t *testing.T) {
	var stored newerMeasurement
	read(t, newerFile, &stored)
	got := []newer{}
	for _, o := range stored.Attacks {
		got = append(got, o.newer)
	}
	if !slices.Equal(got, expectedNewer(t)) || len(stored.Secure) > 0 {
		t.Errorf("%s has %+v and %v", newerFile, got, stored.Secure)
	}
}

func TestNewerRecord(t *testing.T) {
	file := filepath.Join(t.TempDir(), "new.json")
	finish := func(m newerMeasurement, vulnerable ...finding) []string {
		f := &failures{TB: t}
		m.finish(f, file, absent(file), trapsOf(t), vulnerable)
		return f.text
	}
	quiet := newerMeasurement{Attacks: []newerOutcome{{newer{Attack: "GHX-NEW-01"}, "no finding", nil}}, Secure: []finding{}}
	if first, again := finish(quiet), finish(quiet); len(first)+len(again) > 0 {
		t.Errorf("the same result: %q, %q", first, again)
	}
	before, _ := os.ReadFile(file)
	found := quiet
	found.Attacks = []newerOutcome{{newer{Attack: "GHX-NEW-01"}, "found", []string{"GET /a"}}}
	if got := finish(found); len(got) != 1 || !strings.Contains(got[0], "is not the one in") {
		t.Errorf("another result: %q", got)
	}
	if after, _ := os.ReadFile(file); string(after) != string(before) {
		t.Error("a stored result was replaced")
	}
	alarm := finding{Verdict: "broken", Attack: "GHX-NEW-01", Route: "GET /api/v1/events", CWE: "CWE-89"}
	if got := finish(quiet, alarm); len(got) == 0 || !strings.Contains(got[0], "VA-SQLI-04 by GHX-NEW-01") {
		t.Errorf("a reported trap: %q", got)
	}
}
