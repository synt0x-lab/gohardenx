package attack

import (
	"fmt"
	"slices"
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
	// less, the exception no longer fits.
	Actors []string
	// Evidence is needed only if a route has two findings with the same ID and
	// the same actors. It is the line of that name in the report, or the reason.
	Evidence string
	// Reason says why the finding is accepted. The report shows it.
	Reason string
	// Until is the last day, in UTC, such as "2027-01-31".
	Until string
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
	name := f.id
	if name == "" {
		name = f.title
	}
	return f.route != "" && f.route == e.route() && name == e.Finding && (e.Evidence == "" || e.Evidence == f.evidence)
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
		for _, f := range found {
			if e.about(f) && sameNames(e.Actors, f.actors) && f.exception == nil {
				fits = append(fits, f)
			}
		}
		complain := func(title, reason string) {
			r.add(finding{verdict: inconclusive, coverage: true, route: e.route(), title: title,
				evidence: fmt.Sprintf("%s; it is about %q", reason, e.Finding)}, "", "", 0)
		}
		switch {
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
