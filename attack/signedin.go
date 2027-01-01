package attack

import (
	"net/http"
	"slices"
	"strings"
)

// A public page is attacked without a login. For somebody who is signed in, it may greet them
// by name, and then a browser must not keep it either.

// openSignedIn opens a public page as the first actor. It returns nil for another route, or
// if the answer says nothing.
func (r *runner) openSignedIn(pl plan, got []success) *success {
	p := pl.pattern
	if p.method != http.MethodGet || !r.isPublic(p) {
		return nil
	}
	a := &r.spec.Actors[0]
	c := cell{name: a.Name, owner: got[0].cell.owner, allowed: true, as: signedInOnPublic}
	out := r.request(pl, c, nil, nil)
	if out.problem == nil && cannotJudge(out.status) {
		out.problem = failedFor("a public page for somebody who is signed in", out.status)
	}
	if out.problem != nil {
		r.undecided(p, *out.problem, a.Name)
		return nil
	}
	if storable(out.status, out.header) && personal(true, got, a, out.params, out.exchange) {
		r.answers.count(publicPages, noStore(out.header), p.String(), out.status)
	}
	return &success{c, out}
}

// publicPages names the tally of openSignedIn. It is no value of NotChecked.Check: NoStore
// stands for both.
const publicPages = "public pages"

func noStore(h http.Header) bool {
	return strings.Contains(strings.ToLower(strings.Join(h.Values("Cache-Control"), ",")), "no-store")
}

// judgePublicPages reports the pages that observe has not seen already, for example because
// one of them is a LoginCheck.
func (r *runner) judgePublicPages() {
	t := r.answers.checks[publicPages]
	if t == nil || r.spec.skipReason(NoStore) != "" {
		return
	}
	r.report.good[storedPublic] = t.good
	for _, b := range t.bad {
		if other := r.answers.checks[NoStore]; other != nil && slices.ContainsFunc(other.bad, func(o seenAnswer) bool { return o.route == b.route }) {
			continue
		}
		f := proven(storedPublic, b.route)
		f.perRoute = true
		f.evidence = "for somebody who is signed in, it shows the text in Sees, and Cache-Control has no no-store"
		r.report.add(f, "", "", b.status)
	}
}
