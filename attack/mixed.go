package attack

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
)

// Mixed IDs: a request such as DELETE /projects/{p}/issues/{n} may check that
// the project is the user's own and forget to check that the issue belongs to
// it. Then an own project together with an issue of somebody else gets through,
// while an attack with both IDs of the other user is refused.
//
// The values of a request have an order: the placeholders of the path, then
// those of the query, then those of the body. The order is cut at each place once, and each cut is tried
// in both directions: own values first, then foreign ones, and the reverse. That
// is twice the number of cuts, so four values need six attacks, not fourteen.
// Values that only a header needs, such as a version, go with the last one.

// attackMixed is called for an actor who got through with an own object.
func (r *runner) attackMixed(pl plan, own cell, proof, known bool) {
	// Which values come from an object shows only when there is one.
	created, prob := r.create(pl, own.name, own.owner, newMarker())
	if prob != nil {
		r.undecided(pl.pattern, *prob, own.name)
		return
	}
	pl.filled = map[string]bool{}
	for k := range created[pl.primaryKind()] {
		pl.filled[k] = true
	}
	n := len(pl.mixable())
	knownFor := map[string]bool{pl.primary: known}
	_, strange := r.ownersFor(own.name, pl.owners)
	try := func(c cell) {
		for _, kind := range pl.foreignKinds(c.mix) {
			if r.relationOf(c.name, r.partner(c.name, c.owner, kind)).own() {
				continue // the other user has it from a group that the actor is in too
			}
			of := pl
			of.primary = kind
			if _, ok := knownFor[kind]; !ok {
				// How does an own object of this kind show?
				out := r.attempt(of, own)
				knownFor[kind] = out.problem == nil && (out.changed || out.sawMarker && !pl.pattern.writes())
			}
			r.judgeMixed(of, c, r.attempt(of, c), proof, knownFor[kind])
		}
	}
	for cut := 1; cut < n; cut++ {
		for _, ownFirst := range []bool{true, false} {
			for _, other := range strange {
				try(cell{name: own.name, owner: other, mix: &mix{first: cut, ownFirst: ownFirst, own: own.owner}})
			}
		}
	}
	for _, s := range r.swaps(pl, own, strange) {
		c := cell{name: own.name, owner: s.owner, mix: &mix{own: own.owner, swap: &s}}
		if kinds := pl.foreignKinds(c.mix); len(kinds) == 1 && slices.ContainsFunc(pl.mixable(), func(k string) bool { return pl.ownKey(c.mix, k) }) {
			try(c)
		}
	}
}

// judgeMixed asks for evidence that the object of the other user was reached.
// An answer that differs from the one for a missing object is none: where
// numbers begin anew in each project, the pair may name another own object.
func (r *runner) judgeMixed(pl plan, c cell, out outcome, proof, known bool) {
	p, values := pl.pattern, pl.describe(c.mix)
	f := proven(mixedIDs, p.String())
	f.what = append([]string{values}, out.did(p)...)
	f.repeat = fmt.Sprintf("%s as %s, with %s of a fresh %s of %s (credentials omitted)", p, c.name, values, pl.primary, r.partner(c.name, c.owner, pl.primary))
	// The page may show an own object, or other data of the foreign one. Only an
	// empty answer to a write that changed nothing tells enough.
	silent := known && p.writes() && strings.TrimSpace(out.body) == ""
	switch {
	case out.problem != nil:
		r.undecided(p, *out.problem, c.name)
	case out.same && r.relationOf(c.name, c.owner) == mate:
		// Both have the value of their group, so this is no mix. The attack on the object of the other user has sent it.
	case out.same:
		note(&r.report.mixSame, p.String()+", "+values)
	case out.changed:
		f.evidence = "the object of the other user was changed or gone when " + r.readerText(pl.primary) + " read it back, after a request with " + values
		r.report.add(f, c.name, "", out.status)
	case out.sawMarker:
		f.evidence = "the response contained the unique marker of the other user's object, after a request with " + values
		r.report.add(f, c.name, "", out.status)
	case slices.Contains([]int{http.StatusConflict, http.StatusPreconditionFailed, http.StatusPreconditionRequired}, out.status):
		note(&r.report.mixConflict, p.String()+", "+values)
	case cannotJudge(out.status):
		r.undecided(p, problem{title: "the attack with an own and a foreign ID ended in an error", status: out.status,
			reason: "a server error, a timeout or a rate limit is not a refusal"}, c.name)
	case out.status < 400 && !silent && !r.isRefusal(out, c.name):
		note(&r.report.mixUnclear, p.String()+", "+values)
	default:
		r.report.hold(p.String(), !proof && out.status >= 400)
		if p.writes() && !known {
			note(&r.report.unchecked, p.String())
		}
	}
}

// mixable lists the keys that a cut can separate: those that objects fill, in
// the path, in the query and in the body.
func (pl plan) mixable() []string {
	path := pl.pattern.placeholders()
	return slices.DeleteFunc(pl.keys(), func(k string) bool {
		return pl.kindOf(k) == "" || !slices.Contains(path, k) && !slices.Contains(keysIn(pl.request.Query), k) && !slices.Contains(pl.request.Body.keys(), k)
	})
}

// kindOf returns the kind of object that fills a key, or "" if Request.Params
// does.
func (pl plan) kindOf(key string) string {
	if ref, bound := pl.rule.Params[key]; bound {
		return ref.Object
	}
	if pl.filled[key] {
		return pl.primaryKind()
	}
	return ""
}

// ownKey reports whether the attacker's own object fills the key.
func (pl plan) ownKey(m *mix, key string) bool {
	if m.swap != nil {
		return pl.kindOf(key) != m.swap.kind
	}
	keys := pl.mixable()
	i := slices.Index(keys, key)
	if i < 0 {
		i = len(keys) - 1 // a header goes with the last ID
	}
	return (i < m.first) == m.ownFirst
}

// foreignKinds lists the kinds whose object of the other user is named.
func (pl plan) foreignKinds(m *mix) []string {
	var out []string
	for _, k := range pl.mixable() {
		if kind := pl.kindOf(k); !pl.ownKey(m, k) && !slices.Contains(out, kind) {
			out = append(out, kind)
		}
	}
	return out
}

func (pl plan) describe(m *mix) string {
	var own, foreign []string
	for _, k := range pl.mixable() {
		if pl.ownKey(m, k) {
			own = append(own, "{"+k+"}")
		} else {
			foreign = append(foreign, "{"+k+"}")
		}
	}
	return "an own " + strings.Join(own, " and ") + " and a foreign " + strings.Join(foreign, " and ")
}

// mixed replaces some of the foreign values by those of an own object. It returns
// nil if the result would be the same as one of the two. That can be chance, so
// it tries again with other own objects.
func (r *runner) mixed(pl plan, c cell, foreign Params) (Params, *problem) {
	for range 3 {
		created, prob := r.create(pl, c.name, c.mix.own, newMarker())
		if prob != nil {
			return nil, prob
		}
		own, missing := pl.resolve(created)
		if missing != "" {
			return nil, &problem{title: "nothing fills {" + missing + "}", reason: "New returned it for one owner and not for the other"}
		}
		out := Params{}
		for k := range foreign {
			out[k] = foreign[k]
			if pl.ownKey(c.mix, k) {
				out[k] = own[k]
			}
		}
		differs := func(from Params) bool {
			return slices.ContainsFunc(pl.mixable(), func(k string) bool { return out[k] != from[k] })
		}
		if differs(own) && differs(foreign) {
			return out, nil
		}
	}
	return nil, nil
}
