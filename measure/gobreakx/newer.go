package gobreakx

import "slices"

// The attacks that are new in v0.2 have expectations of their own, in expected-0.2.json. The
// older ones are judged without them, so that a result stays comparable: expected.json
// matches by route, and a new attack may succeed on the route of an older case.

// A newer is an expectation about one new attack. Unlike in expected.json, a finding belongs
// to it by the ID of its attack.
type newer struct {
	Case          string `json:"case"` // empty if no case is about it
	Attack        string `json:"attack"`
	Expect        string `json:"expect"`
	Configuration string `json:"configuration"`
}

// A newerOutcome says what became of one.
type newerOutcome struct {
	newer
	Outcome string   `json:"outcome"`
	Routes  []string `json:"routes,omitempty"`
}

const (
	notYet = "not in this version"
	// Whoever wrote the Spec knew the case and named what to look for. So this is no find of
	// gohardenx itself, and it is never counted as one.
	foundAsTold = "found, because the Spec names it"
)

// apart separates the findings of the new attacks from the others.
func apart(expected []newer, findings []finding) (older, fresh []finding) {
	older, fresh = []finding{}, []finding{}
	for _, f := range findings {
		if slices.ContainsFunc(expected, func(n newer) bool { return n.Attack == f.Attack }) {
			fresh = append(fresh, f)
		} else {
			older = append(older, f)
		}
	}
	return older, fresh
}

// judgeNewer says what became of the new attacks. known are the IDs that this version has.
// A finding counts if the secure image does not have it on the same route.
func judgeNewer(expected []newer, known []string, vulnerable, secure []finding) []newerOutcome {
	var out []newerOutcome
	for _, n := range expected {
		o := newerOutcome{newer: n, Outcome: "no finding"}
		for _, f := range vulnerable {
			same := func(s finding) bool { return s.Attack == f.Attack && s.Route == f.Route }
			if f.Attack == n.Attack && !slices.ContainsFunc(secure, same) {
				o.Outcome, o.Routes = "found", append(o.Routes, f.Route)
			}
		}
		slices.Sort(o.Routes)
		switch told := n.Configuration != "" && n.Configuration != "none"; {
		case len(o.Routes) > 0 && told:
			o.Outcome = foundAsTold
		case len(o.Routes) == 0 && n.Expect == notMeasurable:
			o.Outcome = notMeasurable
		}
		if !slices.Contains(known, n.Attack) {
			o.Outcome = notYet
		}
		out = append(out, o)
	}
	return out
}
