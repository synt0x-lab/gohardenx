package gobreakx

import (
	"regexp"
	"slices"
	"strings"
)

// A finding is one finding of a report on one route.
type finding struct {
	Verdict string   `json:"verdict"`
	Attack  string   `json:"attack,omitempty"` // empty if nothing was proven
	Route   string   `json:"route,omitempty"`
	Title   string   `json:"title"`
	Actors  []string `json:"actors,omitempty"`
}

var (
	heading = regexp.MustCompile(`^(BROKEN|INCONCLUSIVE)  (?:(GHX-[A-Z]+-[0-9]{2})  )?(?:((?:[A-Z]+ )?/\S*): )?(.*?)(?: \[CWE-[0-9]+\])?$`)
	quoted  = regexp.MustCompile(`"([^"]*)"`)
)

// readReport reads the findings from the text of a report. A finding with a list of
// routes becomes one for each.
func readReport(text string) []finding {
	var out []finding
	var at *finding
	listed := false
	for line := range strings.Lines(text) {
		line = strings.TrimSuffix(line, "\n")
		if m := heading.FindStringSubmatch(line); m != nil {
			out = append(out, finding{Verdict: strings.ToLower(m[1]), Attack: m[2], Route: m[3], Title: m[4]})
			at, listed = &out[len(out)-1], false
			continue
		}
		if at == nil {
			continue
		}
		if actors, ok := strings.CutPrefix(line, "  actors:"); ok {
			at.Actors = strings.Split(strings.TrimSpace(actors), ", ")
		}
		if route, ok := strings.CutPrefix(line, "\t"); ok {
			if q := quoted.FindStringSubmatch(route); q != nil {
				route = q[1]
			}
			if listed {
				one := *at
				out = append(out, one)
				at = &out[len(out)-1]
			}
			at.Route, listed = route, true
		} else if line != "" && !strings.HasPrefix(line, " ") {
			at = nil // the rest of the report
		}
	}
	return out
}

// An expectation is a case in expected.json.
type expectation struct {
	ID      string   `json:"id"`
	Title   string   `json:"title"`
	Trap    bool     `json:"trap"`
	Expect  string   `json:"expect"`
	Attacks []string `json:"attacks"`
	Route   string   `json:"route"`
}

// An outcome says what became of one case in the vulnerable image.
type outcome struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Trap     bool     `json:"trap,omitempty"`
	Expected string   `json:"expected"`
	Outcome  string   `json:"outcome"`
	Attacks  []string `json:"attacks,omitempty"`
	Signal   string   `json:"signal,omitempty"` // an inconclusive finding, which proves nothing
}

// judge compares a report of the vulnerable image with the expectations. A case counts
// as found if an attack succeeded on its route and not on the same route of the secure
// image. If expected.json names attacks, all of them must have succeeded.
func judge(cases []expectation, vulnerable, secure []finding) []outcome {
	var out []outcome
	for _, c := range cases {
		o := outcome{ID: c.ID, Title: c.Title, Trap: c.Trap, Expected: c.Expect, Outcome: c.Expect}
		if c.Route != "" {
			o.Outcome = "missed"
			for _, f := range vulnerable {
				if f.Route != c.Route || slices.ContainsFunc(secure, func(s finding) bool { return s.Route == f.Route && s.Attack == f.Attack && s.Title == f.Title }) {
					continue
				}
				if f.Verdict == "broken" {
					o.Attacks = append(o.Attacks, f.Attack)
				} else {
					o.Signal = f.Title
				}
			}
			slices.Sort(o.Attacks)
			if len(o.Attacks) > 0 && !slices.ContainsFunc(c.Attacks, func(id string) bool { return !slices.Contains(o.Attacks, id) }) {
				o.Outcome = "found"
			}
		}
		out = append(out, o)
	}
	return out
}

// unexpected returns the proven findings in the vulnerable image that belong to no case
// and that the secure image does not have.
func unexpected(cases []expectation, vulnerable, secure []finding) []finding {
	out := []finding{}
	for _, f := range vulnerable {
		if f.Verdict == "broken" && !slices.ContainsFunc(cases, func(c expectation) bool { return c.Route != "" && c.Route == f.Route }) &&
			!slices.ContainsFunc(secure, func(s finding) bool { return s.Route == f.Route && s.Attack == f.Attack }) {
			out = append(out, f)
		}
	}
	return out
}
