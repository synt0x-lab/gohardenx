package gobreakx

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func trapsOf(t *testing.T) []trap {
	t.Helper()
	b, err := os.ReadFile("traps.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct{ Traps []trap }
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Traps
}

func TestTrapsFile(t *testing.T) {
	var want, got []string
	for _, c := range expectations(t) {
		if c.Trap {
			want = append(want, c.ID)
		}
	}
	b, err := os.ReadFile("../../attack/attacks.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, trap := range trapsOf(t) {
		got = append(got, trap.ID)
		if trap.Why == "" || len(trap.CWE) == 0 || slices.ContainsFunc(trap.CWE, func(c string) bool { return !strings.HasPrefix(c, "CWE-") }) {
			t.Errorf("%s: it needs a reason and its CWEs", trap.ID)
		}
		for _, id := range trap.Attacks {
			if !strings.Contains(string(b), `"`+id+`"`) {
				t.Errorf("%s: there is no attack %s", trap.ID, id)
			}
		}
		for _, variant := range []string{"vulnerable", "secure"} {
			if trap.Route != "" && !slices.Contains(routesOf(t, variant), trap.Route) {
				t.Errorf("%s: the %s image has no route %s", trap.ID, variant, trap.Route)
			}
		}
	}
	slices.Sort(want)
	slices.Sort(got)
	if len(want) != 13 || !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestTrap(t *testing.T) {
	const at = "GET /api/v1/events"
	sql := trap{ID: "VA-SQLI-04", Route: at, CWE: []string{"CWE-89", "CWE-943"}, Attacks: []string{"GHX-SQL-01"}, Why: "none"}
	about := func(change func(*trap)) trap { out := sql; change(&out); return out }
	broken := func(route, attack, cwe string) []finding {
		return []finding{{Verdict: "broken", Route: route, Attack: attack, CWE: cwe, Title: "x"}}
	}
	for name, tt := range map[string]struct {
		trap     trap
		findings []finding
		want     string
	}{
		"silence":                    {sql, nil, notReported},
		"by its CWE":                 {sql, broken(at, "GHX-NEW-01", "CWE-943"), reported},
		"by its attack":              {sql, broken(at, "GHX-SQL-01", "CWE-1"), reported},
		"by its CWE, no attack":      {about(func(t *trap) { t.Attacks = nil }), broken(at, "GHX-NEW-01", "CWE-89"), reported},
		"other CWE":                  {sql, broken(at, "GHX-CACHE-01", "CWE-525"), notReported},
		"longer CWE":                 {sql, broken(at, "GHX-NEW-01", "CWE-8"), notReported},
		"other method":               {sql, broken("POST /api/v1/events", "GHX-SQL-01", "CWE-89"), notReported},
		"other route":                {sql, broken(at+"/{id}", "GHX-SQL-01", "CWE-89"), notReported},
		"inconclusive":               {sql, []finding{{Verdict: "inconclusive", Route: at, Title: "x"}}, notMeasurable},
		"inconclusive everywhere":    {sql, []finding{{Verdict: "inconclusive", Title: "x"}}, notMeasurable},
		"inconclusive elsewhere":     {sql, []finding{{Verdict: "inconclusive", Route: "GET /", Title: "x"}}, notReported},
		"reported and inconclusive":  {sql, append(broken(at, "GHX-SQL-01", "CWE-89"), finding{Verdict: "inconclusive", Route: at}), reported},
		"no route":                   {about(func(t *trap) { t.Route = "" }), broken("", "GHX-SQL-01", "CWE-89"), notMeasurable},
		"no attack":                  {about(func(t *trap) { t.Attacks = nil }), nil, notMeasurable},
		"its route was not attacked": {about(func(t *trap) { t.Route = "GET /other" }), nil, notMeasurable},
	} {
		got, why, attacks := tt.trap.judge([]string{at}, tt.findings)
		if got != tt.want || (why == "") != (got != notMeasurable) || (len(attacks) > 0) != (got == reported) {
			t.Errorf("%s: %s, %q, %v, want %s", name, got, why, attacks, tt.want)
		}
	}
}

// failures keeps what would make a test fail.
type failures struct {
	testing.TB
	text []string
}

func (f *failures) Helper()                      {}
func (f *failures) Logf(string, ...any)          {}
func (f *failures) Errorf(s string, args ...any) { f.text = append(f.text, fmt.Sprintf(s, args...)) }

// A trap that is reported makes the measurement fail, and the stored file says so.
func TestReportedTrap(t *testing.T) {
	measured := func(vulnerable, secure []finding) *measurement {
		cases, traps := expectations(t), trapsOf(t)
		return &measurement{Counts: map[string]int{}, Cases: judge(cases, traps, nil, vulnerable, secure), Secure: secure,
			Unexpected: unexpected(cases, vulnerable, secure), Beside: besideTraps(traps, "secure", secure)}
	}
	finish := func(m *measurement, file string, write bool) []string {
		f := &failures{TB: t}
		m.finish(f, file, write)
		return f.text
	}
	stored := func(file string) measurement {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var m measurement
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	alarm := []finding{{Verdict: "broken", Attack: "GHX-NEW-01", Route: "GET /api/v1/events", Title: "SQL", CWE: "CWE-89"}}
	nothing := []finding{}

	quiet, noisy := filepath.Join(t.TempDir(), "quiet.json"), filepath.Join(t.TempDir(), "noisy.json")
	if got := finish(measured(nothing, nothing), quiet, true); len(got) != 0 {
		t.Errorf("no trap was reported: %q", got)
	}
	if got := finish(measured(nothing, nothing), quiet, false); len(got) != 0 {
		t.Errorf("the same result: %q", got)
	}
	if m := stored(quiet); m.Counts[notMeasurable] != 13 || m.Counts[reported] != 0 || m.Counts["no finding"] != 0 {
		t.Errorf("stored %v", m.Counts)
	}
	for name, m := range map[string]func() *measurement{
		"in the vulnerable image": func() *measurement { return measured(alarm, nothing) },
		"in the secure image":     func() *measurement { return measured(nothing, alarm) },
	} {
		_ = os.Remove(noisy)
		if got := finish(m(), noisy, true); len(got) != 1 || !strings.Contains(got[0], "VA-SQLI-04 by GHX-NEW-01") {
			t.Errorf("%s: want one failure that names the trap, got %q", name, got)
		}
		i := slices.IndexFunc(stored(noisy).Cases, func(o outcome) bool { return o.ID == "VA-SQLI-04" })
		if o := stored(noisy).Cases[i]; o.Outcome != reported || o.Expected != "no finding" || !slices.Equal(o.Attacks, []string{"GHX-NEW-01"}) {
			t.Errorf("%s: stored %+v", name, o)
		}
		if got := finish(m(), noisy, false); len(got) != 1 || !strings.Contains(got[0], "VA-SQLI-04") {
			t.Errorf("%s: a stored false alarm must fail again: %q", name, got)
		}
		if got := finish(m(), quiet, false); len(got) != 2 {
			t.Errorf("%s: want a difference and a false alarm: %q", name, got)
		}
	}
}

func TestBesideTraps(t *testing.T) {
	traps := trapsOf(t)
	cache := finding{Verdict: "broken", Attack: "GHX-CACHE-01", Route: "GET /api/v1/events", Title: "x", CWE: "CWE-525"}
	alarm := cache
	alarm.CWE = "CWE-89" // of one of the two traps there
	elsewhere := cache
	elsewhere.Route = "GET /"
	got := besideTraps(traps, "secure", []finding{cache, alarm, elsewhere})
	if len(got) != 2 || !slices.Equal(got[0].Traps, []string{"VA-CRYPT-04", "VA-SQLI-04"}) || !slices.Equal(got[1].Traps, []string{"VA-CRYPT-04"}) || got[0].Image != "secure" {
		t.Errorf("got %+v", got)
	}
}

func TestReadFallback(t *testing.T) {
	got := readReport("BROKEN  GHX-ACCESS-08  GET / (fallback): somebody gets in where nobody may [CWE-862]\n")
	if len(got) != 1 || got[0].Route != "GET / (fallback)" || got[0].CWE != "CWE-862" || got[0].Title != "somebody gets in where nobody may" {
		t.Errorf("got %+v", got)
	}
}
