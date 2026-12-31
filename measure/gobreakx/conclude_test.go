package gobreakx

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// files are those of one measurement.
type files struct{ older, newer, newest string }

// conclude judges the reports, and stores each result or compares it with the stored one. m says when and
// with what they were made. foreign are the answers for foreign hosts, by image. attacked are the routes with a
// rule in the main Spec.
func conclude(t testing.TB, m measurement, runs map[string]map[string]run, seconds, foreign map[string]map[string]int, attacked []string, to files, write bool) {
	t.Helper()
	variants := []string{"vulnerable", "secure"}
	_, newestIDs := knownAttacks(t, "v0.3.")
	aims := expectedNewest(t)
	newest := newestMeasurement{
		About: "What the attacks that are new in v0.3 find in gobreakx, compared with expected-0.3.json, and what else was not there before. " + m.About,
		Date:  m.Date, Gohardenx: m.Gohardenx, Source: m.Source, Gobreakx: m.Gobreakx, Images: m.Images, Go: m.Go,
		Seconds: seconds, Foreign: foreign, Summary: map[string]map[string]string{}, Reports: map[string]map[string][]string{},
	}
	reports, byNewest := map[string][]finding{}, map[string][]finding{}
	for _, variant := range variants {
		newest.Summary[variant], newest.Reports[variant] = map[string]string{}, map[string][]string{}
		for spec, one := range runs[variant] {
			newest.Reports[variant][spec] = strings.Split(one.text, "\n")
			newest.Summary[variant][spec], _, _ = strings.Cut(strings.TrimPrefix(one.text, "gohardenx: "), "\n")
			older, fresh := apart(newestIDs, readReport(one.text))
			byNewest[variant] = append(byNewest[variant], fresh...)
			if spec == mainSpec { // the older results are only about this one
				reports[variant], m.Seconds[variant], m.Summary[variant] = older, seconds[variant][spec], newest.Summary[variant][spec]
			}
		}
	}
	newest.Attacks, newest.Codes = judgeAims(aims.Attacks, newestIDs, runs), judgeCodes(aims.Codes, draftPage, runs)
	newest.More, newest.Secure = moreFound(newestIDs, knownBefore(t), runs), append([]finding{}, byNewest["secure"]...)
	newest.finish(t, to.newest, write && absent(to.newest), trapsOf(t), byNewest["vulnerable"]) // first, so that nothing below can lose it

	expected := expectedNewer(t)
	fresh, newerIDs := map[string][]finding{}, []string{}
	for _, n := range expected {
		newerIDs = append(newerIDs, n.Attack)
	}
	for _, variant := range variants {
		reports[variant], fresh[variant] = apart(newerIDs, reports[variant])
	}
	cases, traps := expectations(t), trapsOf(t)
	m.Cases = judge(cases, traps, attacked, reports["vulnerable"], reports["secure"])
	m.Secure = reports["secure"]
	m.Unexpected = unexpected(cases, reports["vulnerable"], reports["secure"])
	for _, variant := range variants {
		m.Beside = append(m.Beside, besideTraps(traps, variant, reports[variant])...)
	}
	m.finish(t, to.older, write && absent(to.older))
	ids, _ := knownAttacks(t, "v0.2.")
	n := newerMeasurement{
		About: "What the attacks that are new in v0.2 find in gobreakx, compared with expected-0.2.json. " + m.About,
		Date:  m.Date, Gohardenx: m.Gohardenx, Source: m.Source, Gobreakx: m.Gobreakx, Images: m.Images, Go: m.Go, Seconds: m.Seconds, Summary: m.Summary,
		Attacks: judgeNewer(expected, ids, fresh["vulnerable"], fresh["secure"]), Secure: fresh["secure"],
	}
	n.finish(t, to.newer, write && absent(to.newer), traps, fresh["vulnerable"])
}

// One measurement gives three results. What is new stays out of the older two, but a new finding of an
// older attack does not.
func TestConclude(t *testing.T) {
	main, drafts := bothSpecs()
	const older = quietReport + `
BROKEN  GHX-LOGIN-02  POST /api/v1/session: the answer tells whether an account exists [CWE-204]
  evidence: x

BROKEN  GHX-CORS-01  GET /api/v1/me: read by another origin [CWE-942]

BROKEN  GHX-COOKIE-01  POST /api/v1/session: the session cookie has no HttpOnly [CWE-1004]
`
	const again = older + "\nBROKEN  GHX-ACCESS-07  GET /t/{ticketId}/cancel: an answer tells that the object exists [CWE-204]\n"
	dir := t.TempDir()
	to := files{filepath.Join(dir, "older"), filepath.Join(dir, "newer"), filepath.Join(dir, "newest")}
	measure := func(text string, write bool) []string {
		runs := map[string]map[string]run{"vulnerable": {mainSpec: {main, text}, draftSpec: {drafts, linkReport}}, "secure": {mainSpec: {main, quietReport}, draftSpec: {drafts, quietReport}}}
		seconds := map[string]map[string]int{"vulnerable": {mainSpec: 5, draftSpec: 2}, "secure": {mainSpec: 4, draftSpec: 1}}
		f := &failures{TB: t}
		conclude(f, measurement{Seconds: map[string]int{}, Summary: map[string]string{}, Counts: map[string]int{}}, runs, seconds, nil, nil, to, write)
		return f.text
	}
	if first, second := measure(older, true), measure(older, false); len(first)+len(second) > 0 {
		t.Fatalf("the same result: %q, %q", first, second)
	}
	var old measurement
	var newer newerMeasurement
	var newest newestMeasurement
	read(t, to.older, &old)
	read(t, to.newer, &newer)
	read(t, to.newest, &newest)
	if old.Seconds["vulnerable"] != 5 || old.Summary["secure"] != "0 broken, 0 inconclusive, 9 checks held" || len(old.Unexpected)+len(old.Secure) > 0 ||
		len(old.Beside) != 1 || old.Beside[0].Attack != "GHX-COOKIE-01" {
		t.Errorf("the older result has %v, %v, %v, %v", old.Seconds, old.Summary, old.Unexpected, old.Beside)
	}
	if o := newer.Attacks[0]; o.Attack != "GHX-CORS-01" || o.Outcome != "found" || !slices.Equal(o.Routes, []string{"GET /api/v1/me"}) || len(newer.Attacks) != 7 {
		t.Errorf("the result of v0.2 has %+v", newer.Attacks)
	}
	found := []string{}
	for _, o := range newest.Attacks {
		if len(o.Found) > 0 {
			found = append(found, o.Attack+" "+o.Outcome["vulnerable"]+" "+o.Outcome["secure"])
		}
	}
	if !slices.Equal(found, []string{"GHX-LOGIN-02 found held", "GHX-LINK-01 found held"}) || len(newest.More)+len(newest.Secure) > 0 || newest.Seconds["secure"][draftSpec] != 1 ||
		!strings.HasPrefix(newest.Summary["vulnerable"][draftSpec], "1 broken") || !slices.Contains(newest.Reports["vulnerable"][draftSpec], "  status:   200") {
		t.Errorf("the result of v0.3 has %q, %+v, %+v, %v", found, newest.More, newest.Seconds, newest.Summary)
	}
	if got := measure(again, true); len(got) != 2 || !strings.Contains(got[0], "of v0.3 is not the one in") || !strings.Contains(got[1], to.older) {
		t.Errorf("an older attack finds more: %q", got)
	}
}
