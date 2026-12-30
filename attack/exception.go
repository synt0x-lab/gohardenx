package attack

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Exception accepts one finding on one route for a limited time. The report
// always shows it. It makes the test fail again when it has expired, and also
// when nothing is left that it fits.
//
//	{
//		Route: "GET /export", Finding: "GHX-ACCESS-02",
//		Actors: []string{"ben"},
//		Reason: "ticket 412: the old client still needs it", Until: "2027-01-31",
//	}
type Exception struct {
	Route string
	// Finding is the ID of the attack, such as "GHX-ACCESS-02". The report shows it
	// before the route. The file attacks.json lists all of them. An inconclusive finding
	// has no ID, so for one of those this is its title.
	Finding string
	// Actors are exactly those that the finding lists. If one more gets in, or one
	// less, the exception no longer fits. Without Actors, it fits only a finding that lists none.
	Actors []string
	// Evidence is the line of that name in the report, or the reason. It is needed if the attack
	// can succeed in several ways, such as with one field or with another one. Without it, the
	// exception would also accept what is found later, so the test fails, and the report shows
	// the line to copy.
	//
	// This is so for GHX-ACCESS-05 and 06, GHX-BODY-01, GHX-COOKIE-01 to 03, GHX-CORS-01 and 02,
	// GHX-CSRF-01 and 02, GHX-HOST-01, GHX-LINK-01, GHX-LOGIN-01 and 02, GHX-MASS-01,
	// GHX-METHOD-01 and GHX-REDIRECT-01. For GHX-ACCESS-01 to 04 and GHX-LINK-02, it is so if the
	// route is not a GET, because the attack may only show the object, or also change it. A GET
	// that changes the object needs it too. It is also needed if a route has two findings with the
	// same ID and the same actors.
	Evidence string
	// Reason says why the finding is accepted. The report shows it.
	Reason string
	// Until is the last day, in UTC, such as "2027-01-31".
	Until string
}

// severalWays are the attacks whose ID does not say what exactly succeeded. Their findings have it in
// what and in evidence. Those in severalOnWrites have it if the route can change something.
var (
	severalWays = []string{
		mixedIDs, leakingList, unlimitedBody, foreignRead, foreignWrite, foreignHostAnswered, crossSiteWrite, subdomainWrite,
		withoutRightCode, keptSession, knownAccount, extraField, otherMethod, openRedirect,
		cookieScript, cookieSameSite, cookieSecure,
	}
	severalOnWrites = []string{visitorGetsIn, roleMissing, ownerRole, foreignObject, foreignCode}
)

func hasWays(id, route string) bool {
	p, err := parsePattern(route)
	return slices.Contains(severalWays, id) || slices.Contains(severalOnWrites, id) && err == nil && p.writes()
}

// What an attack did, from the worst on. The words are in the file of Spec.Baseline.
const (
	changesIt  = "changes the object"
	showsIt    = "shows the object"
	answersIt  = "answers as after a success"
	noSameSite = "no SameSite"
	fromAnyway = "SameSite=None"
)

// lesser has what is no news if the key is accepted.
var lesser = map[string][]string{changesIt: {showsIt, answersIt}, showsIt: {answersIt}, fromAnyway: {noSameSite},
	otherHost: {hostBegins, hostEnds, hostForwarded}}

// noNews reports whether what succeeded now is no news if the old one is accepted.
func noNews(old, now string) bool {
	return old == now || slices.Contains(lesser[old], now) || old == otherHost && strings.HasPrefix(now, hostEndsShorter)
}

// did says what an attack that got through did. For a route that only reads, the ID says enough, unless it
// changed something all the same.
func (o outcome) did(p pattern) []string {
	switch {
	case o.changed:
		return []string{changesIt}
	case !p.writes():
		return nil
	case o.sawMarker:
		return []string{showsIt}
	}
	return []string{answersIt}
}

// today is replaced in tests.
var today = time.Now

// route returns the pattern as reports write it.
func (e Exception) route() string {
	if p, err := parsePattern(e.Route); err == nil {
		return p.String()
	}
	return ""
}

func (e Exception) invalid() string {
	switch _, err := time.Parse(time.DateOnly, e.Until); {
	case e.route() == "":
		return "it needs a Route"
	case oneLine(e.Finding) == "":
		return "it needs a Finding, the ID in the report"
	case badFinding(e.Finding) != "":
		return badFinding(e.Finding)
	case oneLine(e.Reason) == "":
		return "it needs a Reason"
	case err != nil:
		return "it needs a date in Until, such as \"2027-01-31\""
	}
	return ""
}

func (e Exception) expired() bool {
	last, err := time.Parse(time.DateOnly, e.Until)
	return err != nil || !today().Before(last.AddDate(0, 0, 1))
}

// about reports whether the finding is the one that is meant, for any actors.
func (e Exception) about(f *finding) bool {
	return e.sameAttack(f) && (e.Evidence == f.evidence || e.Evidence == "" && len(f.what) == 0)
}

// sameAttack is about without Evidence.
func (e Exception) sameAttack(f *finding) bool {
	name := f.id
	if name == "" {
		name = f.title
	}
	return f.route != "" && f.route == e.route() && name == e.Finding
}

func sameNames(a, b []string) bool {
	a, b = slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b))
	return slices.Equal(slices.Compact(a), slices.Compact(b))
}

// accept moves the findings that an exception fits out of the way.
func (r *report) accept(exceptions []Exception) {
	r.exceptions = exceptions
	found := slices.Clone(r.findings)
	for _, e := range exceptions {
		var fits []*finding
		var lines []string // to copy
		for _, f := range found {
			switch {
			case !e.sameAttack(f) || !sameNames(e.Actors, f.actors) || f.exception != nil:
			case e.about(f):
				fits = append(fits, f)
			case e.Evidence == "":
				lines = append(lines, "Evidence: "+strconv.Quote(f.evidence)+",")
			}
		}
		complain := func(title, reason string) {
			r.add(finding{verdict: inconclusive, coverage: true, route: e.route(), title: title,
				evidence: fmt.Sprintf("%s; it is about %q", reason, e.Finding), list: lines}, "", "", 0)
		}
		switch {
		case len(lines) > 0:
			complain("an exception does not say what exactly it accepts", "this attack can succeed in several ways, and another one would be accepted unnoticed; look at the finding, and copy the line into the Exception")
		case len(fits) == 0 && len(r.visitorMoved(e, found)) > 0:
			lines = r.visitorMoved(e, found)
			complain("a visitor without a login has another ID than in this exception", "since "+visitorSince+", that is always "+visitorGetsIn+
				". If you still accept what was found, write an Exception for each of the lines")
		case len(fits) == 0:
			complain("an exception is not needed", "no finding has this ID (or title, if it is inconclusive) with exactly these actors; remove it, or look at what changed")
		case len(fits) > 1:
			complain("an exception fits more than one finding", "copy the evidence of one into Evidence")
		default:
			fits[0].exception = &e
			if !e.expired() {
				r.accepted = append(r.accepted, fits[0])
			}
		}
	}
	r.findings = slices.DeleteFunc(r.findings, func(f *finding) bool { return slices.Contains(r.accepted, f) })
}

// visitorMoved returns what to write in place of an exception from before visitorSince, for a visitor who
// had the ID of the others then. It returns nothing if that is not what is wrong. An exception for
// more or fewer actors than now gets no line for them.
func (r *report) visitorMoved(e Exception, found []*finding) []string {
	if len(e.Actors) > 0 && !slices.Contains(e.Actors, Anonymous) {
		return nil
	}
	same := func(f *finding) bool { return f.route == e.route() && (e.Evidence == "" || e.Evidence == f.evidence) }
	line := func(f *finding) string {
		quoted := quoted(f.actors)
		text := "Finding: " + strconv.Quote(f.id) + ", Actors: []string{" + strings.Join(quoted, ", ") + "},"
		if len(f.what) > 0 || e.Evidence != "" {
			text += " Evidence: " + strconv.Quote(f.evidence) + ","
		}
		return text
	}
	var out []string
	moved := false
	for _, f := range found {
		if f.before == e.Finding && same(f) {
			moved = true
			if !slices.ContainsFunc(r.exceptions, func(o Exception) bool { return o.sameAttack(f) }) {
				out = append(out, line(f))
			}
		}
	}
	if !moved {
		return nil
	}
	for _, f := range found {
		others := without(e.Actors, []string{Anonymous})
		if f.id == e.Finding && same(f) && (len(e.Actors) == 0 || sameNames(others, f.actors)) {
			out = append(out, line(f))
		}
	}
	return out
}

// known reports whether an exception or the baseline already tells of this finding, with
// all of its actors. It then says nothing about a defence that was removed.
func (r *report) known(f *finding) bool {
	if slices.ContainsFunc(r.baseline.Accepted, func(e baselineEntry) bool { return e.covers(f) }) {
		return true
	}
	return slices.ContainsFunc(r.exceptions, func(e Exception) bool {
		return e.about(f) && !slices.ContainsFunc(f.actors, func(a string) bool { return !slices.Contains(e.Actors, a) })
	})
}
