package attack

import (
	"net/http"
	"slices"

	"github.com/synt0x-lab/gohardenx/access"
)

// attackList looks for objects of others on a page without an ID in its address.
// The rule of the Read route says who may see an object of another user.
func (r *runner) attackList(pl plan, got, maybe []success) {
	p := pl.pattern
	if p.method != http.MethodGet || slices.ContainsFunc(pl.keys(), func(k string) bool { return pl.kindOf(k) != "" }) {
		return
	}
	values, missing := pl.resolve(nil)
	if missing != "" {
		return // reported already
	}
	tried := false
	for _, g := range slices.Concat(got, maybe) {
		c := g.cell
		var kinds []string
		for _, kind := range sortedKeys(r.spec.Objects) {
			switch rule, ok := r.readRule(kind); {
			case r.spec.Objects[kind].Read == "":
				note(&r.report.listNoRead, kind)
			case !ok:
				note(&r.report.listNoRule, kind)
			case !r.readsForeign(rule, c.name):
				kinds = append(kinds, kind)
			case r.listsAll(kind, rule):
				note(&r.report.listForAll, kind+": "+r.spec.Objects[kind].Read)
			}
		}
		if len(kinds) == 0 {
			continue
		}
		tried = true
		type object struct {
			marker string
			params Params
		}
		own, foreign := map[string][]object{}, map[string][]object{}
		fresh := func(kind, owner string, to map[string][]object) bool {
			o := object{marker: newMarker()}
			var err error
			if o.params, err = r.spec.Objects[kind].New(owner, o.marker); err != nil {
				r.undecided(p, *newFailed(kind, err), "")
				return false
			}
			to[kind] = append(to[kind], o)
			return true
		}
		for _, kind := range kinds {
			mine, strange := r.ownersFor(c.name, r.ownersOf(kind))
			if len(mine) > 0 && !fresh(kind, mine[0], own) {
				return
			}
			for _, owner := range strange {
				if !fresh(kind, owner, foreign) {
					return
				}
			}
		}
		s, prob := r.signIn(c.name, false)
		if prob != nil {
			r.undecided(p, *prob, c.name)
			return
		}
		r.kind = onList
		res, prob := r.send(s, p, values, pl.request.withoutBody(), "")
		r.kind = ""
		if prob != nil {
			r.undecided(p, *prob, c.name)
			return
		}
		sees := func(o object) bool { return res.shows(o.marker, o.params) }
		for _, kind := range kinds {
			switch {
			case slices.ContainsFunc(foreign[kind], sees):
				f := proven(leakingList, p.String())
				f.evidence = "the response contained the unique marker of a fresh " + kind + " that the rule of " + r.spec.Objects[kind].Read + " keeps from this actor"
				f.what = []string{"objects of the kind " + kind}
				f.repeat = p.String() + " as " + c.name + ", after somebody else created a " + kind + " (credentials omitted)"
				r.report.add(f, c.name, "", res.status)
				r.listed[p.String()] = true
			case slices.ContainsFunc(own[kind], sees) && len(foreign[kind]) > 0:
				r.report.hold(p.String(), false)
				r.listed[p.String()] = true
			}
		}
	}
	if tried && !r.listed[p.String()] {
		note(&r.report.listUnchecked, p.String())
	}
}

// listsAll reports whether Read of the kind is a list, and its rule lets at least two owners see the
// objects of each other. That may be right, as in a forum. But if each sees only their own, then no
// list is ever checked for this kind.
func (r *runner) listsAll(kind string, rule access.Rule) bool {
	p, _ := parsePattern(r.spec.Objects[kind].Read)
	q := r.requestFor(p).withoutBody()
	if slices.ContainsFunc((plan{pattern: p, request: q}).keys(), func(k string) bool { return q.Params[k] == "" }) {
		return false // it needs a value from New
	}
	var users []string
	for _, a := range r.spec.Actors {
		if r.ownsOneOf(a.Name, r.ownersOf(kind)) && r.readsForeign(rule, a.Name) {
			note(&users, a.user())
		}
	}
	return len(users) > 1
}

func (r *runner) ownersOf(kind string) []string {
	if o := r.spec.Objects[kind].Owners; len(o) > 0 {
		return o
	}
	return r.users
}

func (r *runner) readRule(kind string) (access.Rule, bool) {
	read, err := parsePattern(r.spec.Objects[kind].Read)
	if err != nil {
		return access.Rule{}, false
	}
	for key, rule := range r.spec.Rules {
		if p, err := parsePattern(key); err == nil && p == read && len(rule.Grants) > 0 {
			return rule, true
		}
	}
	return access.Rule{}, false
}

// readsForeign reports whether a rule lets an actor in who is not the owner.
func (r *runner) readsForeign(rule access.Rule, name string) bool {
	a := r.actor(name)
	return slices.ContainsFunc(rule.Grants, func(g access.Grant) bool {
		switch g.Who {
		case access.WhoAnyone:
			return true
		case access.WhoSignedIn:
			return a != nil
		case access.WhoRole:
			return a != nil && a.Role != "" && slices.Contains(g.Roles, a.Role)
		}
		return false
	})
}
