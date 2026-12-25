package attack

import (
	"net/http"
	"slices"

	"github.com/synt0x-lab/gohardenx/access"
)

// Routes that nobody may use, such as one that answers everybody with 404. A refusal
// usually proves nothing while nobody succeeds. Here, that is what the rule says. So the
// report always lists these routes: a route that works, and fails in the test for
// another reason, would look the same.

// forNobody reports whether the rule is access.Nobody, and whether it is used alone.
func forNobody(rule access.Rule) (nobody, alone bool) {
	nobody = slices.ContainsFunc(rule.Grants, func(g access.Grant) bool { return g.Who == access.WhoNobody })
	return nobody, len(rule.Grants) == 1 && rule.Grants[0].WithRoles == nil && rule.Grants[0].Roles == nil && rule.Grants[0].Object == "" &&
		len(rule.Objects) == 0 && len(rule.Params) == 0 && !rule.Reveals
}

func (r *runner) attackNobody(pl plan) {
	p := pl.pattern
	note(&r.report.nobody, p.String())
	for _, c := range pl.cells {
		out := r.attempt(pl, c)
		switch {
		case out.problem != nil:
			r.undecided(p, *out.problem, c.name)
		case out.sawText:
			f := proven(nobodyMay, p.String())
			f.evidence = "the response contained the text in Shows, which only a successful response has"
			f.repeat = p.String() + " as " + c.name + " (credentials omitted)"
			r.report.add(f, c.name, "", out.status)
			r.measured(pl, c, breaksIn)
		case slices.Contains([]int{http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusGone}, out.status),
			r.isRefusal(out, c.name):
			r.report.hold(p.String(), false)
			r.measured(pl, c, refused)
		default:
			r.undecided(p, problem{title: "cannot tell whether somebody got in where nobody may", status: out.status,
				reason: "only 401, 403, 404, 405, 410, the login page and Spec.Refusals are refusals; another error may come from a bad request, and Shows would prove a success"}, c.name)
		}
	}
}
