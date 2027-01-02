package attack

import (
	"maps"
	"slices"
)

// relation is what an actor has to do with the owner of an object.
type relation int

const (
	outsider relation = iota // another user
	stranger                 // a group without the actor
	mate                     // another user in a group of the actor
	member                   // a group of the actor
	self                     // the user of the actor
)

// own reports whether the actor may use the object like an own one.
func (r relation) own() bool { return r >= member }

// String is how the snapshot calls an object of such an owner.
func (r relation) String() string {
	switch r {
	case self:
		return "own"
	case member:
		return "of a group of the actor"
	case mate:
		return "of another user in the same group"
	case stranger:
		return "of another group"
	}
	return "of another user"
}

// validGroups returns the names of all groups.
func (r *runner) validGroups(bad func(title, reason string)) []string {
	var groups []string
	for _, a := range r.spec.Actors {
		for _, g := range a.Groups {
			note(&groups, g)
			if g == "" || g == Anonymous || g == InvalidSession || slices.Contains(r.users, g) {
				bad("actor "+a.Name+" has a bad group", "every group needs a name, and it must not be that of a user")
			}
		}
	}
	return groups
}

// relationOf says what an owner is for an actor. A visitor has nothing to do with anybody.
func (r *runner) relationOf(actor, owner string) relation {
	if a := r.actor(actor); a != nil && owner != "" {
		switch {
		case a.user() == owner:
			return self
		case slices.Contains(a.Groups, owner):
			return member
		case slices.ContainsFunc(a.Groups, func(g string) bool { return slices.Contains(r.groupsOf(owner), g) }):
			return mate
		}
	}
	if owner != "" && !slices.Contains(r.users, owner) {
		return stranger
	}
	return outsider
}

// groupsOf returns the groups of a user, as all their actors have them.
func (r *runner) groupsOf(user string) []string {
	var out []string
	for i := range r.spec.Actors {
		if a := &r.spec.Actors[i]; a.user() == user {
			for _, g := range a.Groups {
				note(&out, g)
			}
		}
	}
	return out
}

// ownersFor returns all owners whose objects the actor may use, and the others to attack: another user, another
// group, and another user from each group of the actor. An application may look at one of them only, and the
// order of Owners must not decide which one it is.
func (r *runner) ownersFor(actor string, owners []string) (own, strange []string) {
	met, tried := map[string]bool{}, map[relation]bool{}
	for _, o := range owners {
		switch rel := r.relationOf(actor, o); {
		case rel.own():
			own = append(own, o)
		case rel == mate:
			another := false
			for _, g := range r.groupsOf(o) {
				if slices.Contains(r.actor(actor).Groups, g) && !met[g] {
					met[g], another = true, true
				}
			}
			if another {
				strange = append(strange, o)
			}
		case !tried[rel]:
			tried[rel] = true
			strange = append(strange, o)
		}
	}
	return own, strange
}

// ownsOneOf reports whether one of the owners is the user of the actor, or a group of this user.
func (r *runner) ownsOneOf(actor string, owners []string) bool {
	return slices.ContainsFunc(owners, func(o string) bool { return r.relationOf(actor, o).own() })
}

// othersFor returns whose objects somebody is tried on whom the rule does not let in. If they own everything,
// it is one of their own.
func (r *runner) othersFor(pl plan, actor string) []string {
	if len(pl.kinds) > 0 {
		if _, strange := r.ownersFor(actor, pl.owners); len(strange) > 0 {
			return strange
		}
	}
	return []string{r.somebodyElse(pl, actor)}
}

// partner returns who owns an object of the other kind, if owner has one of the first: the same one, a
// group of this user, or a user in this group. It is "" if nobody fits. What the actor may use comes first.
func (r *runner) partner(actor, owner, kind string) string {
	owners := r.ownersOf(kind)
	if slices.Contains(owners, owner) {
		return owner
	}
	if a := r.actor(actor); a != nil && r.relationOf(actor, owner).own() {
		if slices.Contains(owners, a.user()) {
			return a.user()
		}
		if i := slices.IndexFunc(a.Groups, func(g string) bool { return a.user() == owner && slices.Contains(owners, g) }); i >= 0 {
			return a.Groups[i]
		}
	}
	for _, g := range r.groupsOf(owner) {
		if slices.Contains(owners, g) {
			return g
		}
	}
	for _, o := range owners {
		if slices.Contains(r.groupsOf(o), owner) {
			return o
		}
	}
	return ""
}

// besides is one object of somebody else next to own ones.
type besides struct{ kind, owner, near string }

// swaps finds what two owners leave out where a request names several objects, because each of them has one
// object of a kind: a kind that a group owns too, and a user who shares only another group with the actor.
func (r *runner) swaps(pl plan, own cell, strange []string) []besides {
	var out []besides
	a := r.actor(own.name)
	if len(pl.kinds) < 2 || a == nil {
		return nil
	}
	for _, kind := range pl.kinds {
		_, others := r.ownersFor(own.name, r.ownersOf(kind))
		for _, o := range others {
			rel, near := r.relationOf(own.name, o), ""
			switch {
			case rel == outsider:
				continue // the attacks with two owners have tried one
			case rel == mate && own.owner != a.user():
				if !slices.Contains(r.groupsOf(o), own.owner) {
					continue // the group that both are in has its turn
				}
			case rel == mate:
				near = r.near(pl, own, kind, o)
			}
			met := slices.ContainsFunc(strange, func(s string) bool {
				p := r.partner(own.name, s, kind)
				return p == o || rel == stranger && r.relationOf(own.name, p) == stranger
			})
			if !met || near != "" {
				out = append(out, besides{kind, o, near})
			}
		}
	}
	return out
}

// near returns a group that the actor shares with a user, if the group of the own objects is another one.
func (r *runner) near(pl plan, own cell, kind, user string) string {
	shared := r.groupsOf(user)
	for _, k := range pl.kinds {
		p := r.partner(own.name, own.owner, k)
		if k == kind || slices.Contains(r.users, p) || slices.Contains(shared, p) {
			continue
		}
		for _, g := range r.actor(own.name).Groups {
			if slices.Contains(shared, g) && slices.Contains(r.ownersOf(k), g) {
				return g
			}
		}
	}
	return ""
}

// swapped creates own objects, and one of somebody else in place of the own one. same says that the request
// would be the one for the own object.
func (r *runner) swapped(pl plan, c cell, marker string) (created map[string]Params, same bool, prob *problem) {
	s := c.mix.swap
	created = map[string]Params{}
	for _, k := range pl.kinds {
		owner := r.partner(c.name, c.mix.own, k)
		if s.near != "" && !slices.Contains(r.users, owner) && slices.Contains(r.ownersOf(k), s.near) {
			owner = s.near
		}
		params, err := r.spec.Objects[k].New(owner, newMarker())
		if err != nil {
			return nil, false, newFailed(k, err)
		}
		created[k] = params
	}
	own, _ := pl.resolve(created)
	params, err := r.spec.Objects[s.kind].New(s.owner, marker)
	if err != nil {
		return nil, false, newFailed(s.kind, err)
	}
	created[s.kind] = params
	now, _ := pl.resolve(created)
	return created, maps.Equal(own, now), nil
}

// checkGroups makes sure that each group of the actor has another user who can own such an object. Otherwise
// an application that shows the group what belongs to one user looks right.
func (r *runner) checkGroups(pl plan, a Actor) {
	kind := pl.primary
	if !slices.Contains(pl.owners, a.user()) {
		return // only groups own it
	}
	for _, g := range a.Groups {
		if slices.ContainsFunc(pl.owners, func(o string) bool {
			return r.relationOf(a.Name, o) == mate && slices.Contains(r.groupsOf(o), g)
		}) {
			continue
		}
		if why := r.spec.skipReason(GroupMembers); why != "" {
			note(&r.report.skipped, GroupMembers+", "+kind+" of the group "+g+": "+why)
			continue
		}
		r.undecided(pl.pattern, problem{title: "only one user of the group " + g + " can own an object of the kind " + kind, global: true,
			reason: "so nothing shows whether the group gets at what belongs to one user. Add an actor for a second user in this group, " +
				"or add GroupMembers to NotChecked, with a reason"}, a.Name)
	}
}

// checkOutside makes sure that somebody is tried on an object of a group without being in it. If users can own
// such an object too, then the attacks on those would look like enough.
func (r *runner) checkOutside(pl plan, refused []cell) {
	at := slices.IndexFunc(pl.owners, func(o string) bool { return !slices.Contains(r.users, o) })
	if !pl.owned || at < 0 || slices.ContainsFunc(refused, func(c cell) bool { return c.foreign && r.relationOf(c.name, c.owner) == stranger }) {
		return
	}
	r.undecided(pl.pattern, problem{title: "nobody is tried on an object of the kind " + pl.primary + " that belongs to a group", global: true,
		reason: "every actor whom the rule keeps out is in the group " + pl.owners[at] + ", so nothing shows whether somebody else gets at what belongs to it. " +
			"Add an actor who is not in this group"}, "")
}

// groupMayOwn says what may be wrong if somebody in the same group gets in, and the test names no group
// as an owner.
func (r *runner) groupMayOwn(kind string, c cell) string {
	if r.relationOf(c.name, c.owner) != mate || slices.ContainsFunc(r.ownersOf(kind), func(o string) bool { return !slices.Contains(r.users, o) }) {
		return ""
	}
	return "both users are in the same group. If the group owns the " + kind + ", name the group in Owners"
}
