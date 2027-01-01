package attack

import "slices"

// relation is what an actor has to do with the owner of an object.
type relation int

const (
	outsider relation = iota // somebody else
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
	a := r.actor(actor)
	switch {
	case a == nil || owner == "":
		return outsider
	case a.user() == owner:
		return self
	case slices.Contains(a.Groups, owner):
		return member
	case slices.ContainsFunc(a.Groups, func(g string) bool { return slices.Contains(r.groupsOf(owner), g) }):
		return mate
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

// ownersFor returns all owners whose objects the actor may use, and the strangers to attack: one outsider, and
// another user from each group of the actor, because an application may look at one of the groups only.
func (r *runner) ownersFor(actor string, owners []string) (own, strange []string) {
	met, outside := map[string]bool{}, false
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
		case !outside:
			outside = true
			strange = append(strange, o)
		}
	}
	return own, strange
}

// ownsOneOf reports whether one of the owners is the user of the actor, or a group of this user.
func (r *runner) ownsOneOf(actor string, owners []string) bool {
	return slices.ContainsFunc(owners, func(o string) bool { return r.relationOf(actor, o).own() })
}

// partner returns who owns an object of the other kind, if owner has one of the first: the same one, a
// group of this user, or a user in this group. It is "" if nobody fits.
func (r *runner) partner(owner, kind string) string {
	owners := r.ownersOf(kind)
	if slices.Contains(owners, owner) {
		return owner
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

// groupMayOwn says what may be wrong if somebody in the same group gets in, and the test names no group
// as an owner.
func (r *runner) groupMayOwn(kind string, c cell) string {
	if r.relationOf(c.name, c.owner) != mate || slices.ContainsFunc(r.ownersOf(kind), func(o string) bool { return !slices.Contains(r.users, o) }) {
		return ""
	}
	return "both users are in the same group. If the group owns the " + kind + ", name the group in Owners"
}
