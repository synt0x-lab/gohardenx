package gobreakx

import (
	"cmp"
	"maps"
	"slices"
	"strings"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/attack"
)

// The attacks that are new in v0.3 have expectations of their own too, in expected-0.3.json. They say
// what to expect in each image. A draft needs a rule for a page that has another one already, so it
// has a Spec of its own, and there are two runs for each image.

// An aim is an expectation about one attack on some routes.
type aim struct {
	Case          string            `json:"case"` // empty if no case is about it
	Attack        string            `json:"attack"`
	Spec          string            `json:"spec"`
	Routes        []string          `json:"routes"`
	Configuration string            `json:"configuration"`
	Expect        map[string]string `json:"expect"` // by image
}

// An aimed says what became of one.
type aimed struct {
	aim
	Outcome map[string]string   `json:"outcome"`
	Found   map[string][]string `json:"found_on,omitempty"` // routes, by image
}

// A codeAim is an expectation about one way in which the code of a draft is wrong.
type codeAim struct {
	Code   string            `json:"code"` // as the report names it
	Expect map[string]string `json:"expect"`
}

type codeOutcome struct {
	codeAim
	Outcome map[string]string `json:"outcome"`
}

// An other is a finding that is not by a new attack.
type other struct {
	Image string `json:"image"`
	Spec  string `json:"spec"`
	finding
}

const (
	mainSpec, draftSpec, hostSpec = "main", "drafts", "hosts"

	broke        = "found"
	heldOut      = "held"
	inconclusive = "inconclusive"

	opens   = "opens"
	refuses = "refused"
	untried = "not tried"

	wrongCode, codeOfAnother = "GHX-LINK-01", "GHX-LINK-02"
	anotherCode              = "the code of another object"
)

// A run is one Spec against one image.
type run struct {
	spec attack.Spec
	text string // the report
}

// asks reports whether the Spec has what a new attack needs. Without that, silence says nothing.
func asks(s attack.Spec, id string) bool {
	session := func(has func(attack.Session) bool) bool { return slices.ContainsFunc(s.Sessions, has) }
	switch id {
	case "GHX-SESSION-01":
		return session(func(s attack.Session) bool { return s.Logout != "" })
	case "GHX-SESSION-02":
		return session(func(s attack.Session) bool { return s.Disable != nil })
	case "GHX-SESSION-03":
		return session(func(s attack.Session) bool { return s.TakeRole != nil })
	case "GHX-SESSION-04":
		return session(func(s attack.Session) bool { return s.EndOthers != "" })
	case "GHX-SESSION-05":
		return session(func(s attack.Session) bool { return s.Expire != nil })
	case "GHX-LOGIN-01":
		return session(func(s attack.Session) bool { return s.SignIn != "" })
	case "GHX-LOGIN-02":
		return slices.ContainsFunc(slices.Collect(maps.Values(s.Requests)), func(q attack.Request) bool { return q.AccountIn != "" })
	case "GHX-RACE-01":
		return len(s.Races) > 0
	case "GHX-LOG-01":
		return s.Log != nil
	case "GHX-HOST-01":
		return len(s.Hosts) > 0
	case wrongCode, codeOfAnother:
		return slices.ContainsFunc(slices.Collect(maps.Values(s.Rules)), func(rule access.Rule) bool {
			return slices.ContainsFunc(rule.Grants, func(g access.Grant) bool { return g.Who == access.WhoLink })
		})
	}
	return false
}

// skipped are the lists of a report that say that an attack did not run, although the Spec asks for it.
var skipped = map[string]string{
	"GHX-SESSION-03": "Not checked whether a role that was taken away still works",
	"GHX-LOGIN-01":   "Not tried whether a login keeps a session ID from before",
	"GHX-ACCESS-07":  "Not checked whether a refused actor can tell that the object exists",
}

// listed returns the lines of a list in a report. begin is how its title begins.
func listed(text, begin string) []string {
	_, rest, ok := strings.Cut(text, "\n\n"+begin)
	if !ok {
		return nil
	}
	rest, _, _ = strings.Cut(rest, "\n\n")
	_, rest, _ = strings.Cut(rest, ":\n  ")
	return strings.Split(strings.TrimSuffix(rest, "\n"), "\n  ")
}

// evidence returns the evidence of a proven finding.
func evidence(text, id, route string) string {
	_, rest, ok := strings.Cut("\n"+text, "\nBROKEN  "+id+"  "+route+": ")
	if !ok {
		return ""
	}
	rest, _, _ = strings.Cut(rest, "\n\n")
	_, rest, _ = strings.Cut(rest, "\n  evidence: ")
	rest, _, _ = strings.Cut(rest, "\n")
	return rest
}

// inDoubt reports whether something on one of the routes could not be judged. A problem without a route
// of its own may name some in its last line. If it does not, it is about all of them.
func inDoubt(text string, routes ...string) bool {
	for block := range strings.SplitSeq(text, "\n\n") {
		for _, f := range readReport(block) {
			if f.Verdict != inconclusive {
				continue
			}
			about := []string{f.Route}
			if _, list, ok := strings.Cut(block, "\n  routes:   "); ok && f.Route == "" {
				list, _, _ = strings.Cut(list, "\n")
				about = strings.Split(list, ", ")
			}
			if slices.ContainsFunc(about, func(route string) bool { return route == "" || slices.Contains(routes, route) }) {
				return true
			}
		}
	}
	return false
}

// judge says what became of the attack in one run. isNew says that the ID is new in this version: then
// silence can mean that it held. An older attack may not have run at all.
func (a aim) judge(r run, isNew bool) (outcome string, routes []string) {
	at := func(f finding) bool { return slices.Contains(a.Routes, f.Route) }
	found := readReport(r.text)
	for _, f := range found {
		if f.Verdict == "broken" && f.Attack == a.Attack && (at(f) || len(a.Routes) == 0) {
			routes = append(routes, f.Route)
		}
	}
	slices.Sort(routes)
	lines := listed(r.text, cmp.Or(skipped[a.Attack], "no such list"))
	switch {
	case len(routes) > 0:
		return broke, slices.Compact(routes)
	case isNew && !asks(r.spec, a.Attack):
		return notMeasurable, nil
	case a.Attack == codeOfAnother && slices.ContainsFunc(found, func(f finding) bool { return f.Attack == wrongCode && at(f) }):
		return notMeasurable, nil // whoever gets in with any code is not asked again
	case isNew && len(lines) > 0, slices.ContainsFunc(lines, func(line string) bool {
		route, _, _ := strings.Cut(line, ": ")
		return slices.Contains(a.Routes, route)
	}):
		return notMeasurable, nil
	case !isNew:
		return "no finding", nil
	case inDoubt(r.text, a.Routes...):
		return inconclusive, nil
	}
	return heldOut, nil
}

// judgeAims says what became of each expectation. runs are by image, and then by Spec.
func judgeAims(aims []aim, fresh []string, runs map[string]map[string]run) []aimed {
	var out []aimed
	for _, a := range aims {
		o := aimed{aim: a, Outcome: map[string]string{}, Found: map[string][]string{}}
		for image, bySpec := range runs {
			outcome, routes := a.judge(bySpec[a.Spec], slices.Contains(fresh, a.Attack))
			if o.Outcome[image] = outcome; len(routes) > 0 {
				o.Found[image] = routes
			}
		}
		if len(o.Found) == 0 {
			o.Found = nil // as it is read back from a file
		}
		out = append(out, o)
	}
	return out
}

// judgeCodes says for each wrong code whether it opened a draft on the route.
func judgeCodes(codes []codeAim, route string, runs map[string]map[string]run) []codeOutcome {
	var out []codeOutcome
	for _, c := range codes {
		o := codeOutcome{codeAim: c, Outcome: map[string]string{}}
		for image, bySpec := range runs {
			o.Outcome[image] = judgeCode(c.Code, route, bySpec[draftSpec].text)
		}
		out = append(out, o)
	}
	return out
}

func judgeCode(code, route, text string) string {
	with, _, _ := strings.Cut(strings.TrimPrefix(evidence(text, wrongCode, route), "it opens with: "), ". ")
	opened := strings.Split(with, ", ")
	some := with != ""
	switch {
	case slices.Contains(opened, code), code == anotherCode && evidence(text, codeOfAnother, route) != "":
		return opens
	case code == anotherCode && some,
		slices.ContainsFunc(listed(text, "Not tried with every wrong code"), func(line string) bool {
			return strings.HasPrefix(line, route+": "+code+", because ")
		}):
		return untried
	case inDoubt(text, route):
		return inconclusive
	}
	return refuses
}

// known are the last results of the older attacks, with the routes of their cases.
type known struct {
	cases      []outcome
	routes     map[string]string // by case
	unexpected []finding
	secure     []finding
	newer      []newerOutcome
}

// has reports whether an older result shows this finding in the same image.
func (k known) has(image string, f finding) bool {
	same := func(g finding) bool {
		return g.Verdict == f.Verdict && g.Attack == f.Attack && g.Route == f.Route && g.Title == f.Title
	}
	if slices.ContainsFunc(k.secure, same) {
		return true // what the secure image has, the other one has too, and its result does not repeat it
	}
	if image != "vulnerable" {
		return false
	}
	return slices.ContainsFunc(k.unexpected, same) ||
		slices.ContainsFunc(k.newer, func(o newerOutcome) bool { return o.Attack == f.Attack && slices.Contains(o.Routes, f.Route) }) ||
		slices.ContainsFunc(k.cases, func(o outcome) bool {
			return k.routes[o.ID] == f.Route && f.Route != "" && (slices.Contains(o.Attacks, f.Attack) || f.Verdict == inconclusive && o.Signal == f.Title)
		})
}

// moreFound lists what is not by a new attack and was not there before: an older attack that looks at
// more now, or something that could not be judged, which has no ID.
func moreFound(fresh []string, k known, runs map[string]map[string]run) []other {
	out := []other{}
	for _, image := range slices.Sorted(maps.Keys(runs)) {
		for _, spec := range slices.Sorted(maps.Keys(runs[image])) {
			older, _ := apart(fresh, readReport(runs[image][spec].text))
			for _, f := range older {
				if !k.has(image, f) {
					out = append(out, other{image, spec, f})
				}
			}
		}
	}
	return out
}
