package gobreakx

import (
	"slices"
	"strings"
)

// The attacks that are new in v0.9 have expectations of their own too, in expected-0.9.json. Each Spec for them has
// only the routes that it needs, so that the numbers of the older ones can be compared with those before.

const raceSpec, logSpec = "races", "log"

// A ninthAim is an expectation about one limit or one secret. Two limits may be on the same route.
type ninthAim struct {
	Case          string            `json:"case"`
	Attack        string            `json:"attack"`
	Spec          string            `json:"spec"`
	Route         string            `json:"route"`
	About         string            `json:"about"` // the limit or the kind of secret, as the report names it
	Configuration string            `json:"configuration"`
	Expect        map[string]string `json:"expect"` // by image
}

type ninthOutcome struct {
	ninthAim
	Outcome map[string]string `json:"outcome"`
}

// The lists of a report that say that one of these attacks ran and did not get through.
const (
	raceHeld  = "Ten rounds of 20 requests at the same moment did not get past the limit"
	logLooked = "Looked for these in the log"
)

// judge says what became of the attack. Silence proves nothing: only the report's own list shows that it held.
func (a ninthAim) judge(text string) string {
	words, held := "the log has the "+a.About+",", slices.Contains(listed(text, logLooked), a.About)
	if a.Spec == raceSpec {
		words = "more than " + strings.TrimPrefix(a.About, "at most ") + " took effect,"
		held = slices.ContainsFunc(listed(text, raceHeld), func(line string) bool {
			limit, _, _ := strings.Cut(line, " (in one round, ")
			return limit == a.Route+", "+a.About
		})
	}
	switch {
	case slices.ContainsFunc(strings.Split(text, "\n\n"), func(block string) bool { return strings.HasPrefix(evidence(block, a.Attack, a.Route), words) }):
		return broke
	case inDoubt(text, a.Route):
		return inconclusive
	case held:
		return heldOut
	}
	return untried
}

// A spot is a finding of another attack in one of the new Specs.
type spot struct {
	Spec   string `json:"spec"`
	Attack string `json:"attack"`
	Route  string `json:"route"`
}

// besideNinth lists what is broken there, and is not one of the expected findings. texts are by Spec.
func besideNinth(aims []ninthAim, texts map[string]string) []spot {
	out := []spot{}
	for _, spec := range []string{raceSpec, logSpec} {
		for _, f := range readReport(texts[spec]) {
			if f.Verdict == "broken" && !slices.ContainsFunc(aims, func(a ninthAim) bool { return a.Spec == spec && a.Attack == f.Attack && a.Route == f.Route }) {
				out = append(out, spot{spec, f.Attack, f.Route})
			}
		}
	}
	return out
}
