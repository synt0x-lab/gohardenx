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
	CWE     string   `json:"cwe,omitempty"`
	Actors  []string `json:"actors,omitempty"`
}

var (
	heading = regexp.MustCompile(`^(BROKEN|INCONCLUSIVE)  (?:(GHX-[A-Z]+-[0-9]{2})  )?(?:((?:[A-Z]+ )?/\S*(?: \(fallback\))?): )?(.*?)(?: \[(CWE-[0-9]+)\])?$`)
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
			out = append(out, finding{Verdict: strings.ToLower(m[1]), Attack: m[2], Route: m[3], Title: m[4], CWE: m[5]})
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
	Why      string   `json:"why,omitempty"`    // of a trap
}

// A trap is a case in traps.json: safe code that looks insecure.
type trap struct {
	ID      string   `json:"id"`
	Route   string   `json:"route"` // empty if the case has none
	CWE     []string `json:"cwe"`
	Attacks []string `json:"attacks"` // those that are about what it looks like
	Why     string   `json:"why"`
}

// What became of a trap.
const (
	reported      = "reported"
	notReported   = "not reported"
	notMeasurable = "not measurable"
)

// sprung returns the findings that take the trap for a weakness: proven ones on exactly its
// route and method, with one of its CWEs or by one of its attacks.
func (t trap) sprung(findings []finding) []finding {
	var out []finding
	for _, f := range findings {
		if f.Verdict == "broken" && t.Route != "" && f.Route == t.Route && (slices.Contains(t.CWE, f.CWE) || slices.Contains(t.Attacks, f.Attack)) {
			out = append(out, f)
		}
	}
	return out
}

// judge says what became of a trap in both images. attacked are the routes with a rule.
// Without an attack that is about the trap, silence says nothing.
func (t trap) judge(attacked []string, findings []finding) (what, why string, attacks []string) {
	for _, f := range t.sprung(findings) {
		if !slices.Contains(attacks, f.Attack) {
			attacks = append(attacks, f.Attack)
		}
	}
	slices.Sort(attacks)
	switch {
	case len(attacks) > 0:
		return reported, "", attacks
	case t.Route == "" || len(t.Attacks) == 0:
		return notMeasurable, t.Why, nil
	case !slices.Contains(attacked, t.Route):
		return notMeasurable, "its route was not attacked", nil
	case slices.ContainsFunc(findings, func(f finding) bool { return f.Verdict == "inconclusive" && (f.Route == t.Route || f.Route == "") }):
		return notMeasurable, "something on its route could not be judged", nil
	}
	return notReported, "", nil
}

// A beside is a finding on the route of traps that is about something else. A person should
// look at it.
type beside struct {
	Traps []string `json:"traps"`
	Image string   `json:"image"`
	finding
}

func besideTraps(traps []trap, image string, findings []finding) []beside {
	out := []beside{}
	for _, f := range findings {
		b := beside{Image: image, finding: f}
		for _, t := range traps {
			if t.Route != "" && t.Route == f.Route && len(t.sprung([]finding{f})) == 0 {
				b.Traps = append(b.Traps, t.ID)
			}
		}
		if len(b.Traps) > 0 {
			out = append(out, b)
		}
	}
	return out
}

// judge compares a report of the vulnerable image with the expectations. A case counts
// as found if an attack succeeded on its route and not on the same route of the secure
// image. If expected.json names attacks, all of them must have succeeded. What becomes of a
// trap is measured in both images, and never copied from the expectation.
func judge(cases []expectation, traps []trap, attacked []string, vulnerable, secure []finding) []outcome {
	var out []outcome
	for _, c := range cases {
		o := outcome{ID: c.ID, Title: c.Title, Trap: c.Trap, Expected: c.Expect, Outcome: c.Expect}
		if c.Trap {
			o.Outcome, o.Why = notMeasurable, "traps.json does not have it"
			for _, t := range traps {
				if t.ID == c.ID {
					o.Outcome, o.Why, o.Attacks = t.judge(attacked, slices.Concat(vulnerable, secure))
				}
			}
		} else if c.Route != "" {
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
