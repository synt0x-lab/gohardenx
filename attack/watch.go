package attack

import (
	"slices"
	"strconv"
	"strings"
	"time"
)

// watch looks at an object through its Read route just before and just after
// a request, with one login.
type watch struct {
	marker  string
	idle    bool // send a harmless request instead of the attack
	reader  session
	actor   session
	params  Params
	before  exchange
	after   exchange
	gone    bool     // the marker is no longer there
	idles   []*watch // the control rounds, if there were any
	expired bool     // the login of the reader ended; after comes from a new one

	deltaOnce, sortedOnce []string // the results of delta and sorted, which are asked for often
}

func (r *runner) readerOf(kind, owner string) string {
	if as := r.spec.Objects[kind].ReadAs; as != "" {
		return as
	}
	return r.actorOf(owner)
}

// readerText names the reader in a report, the same for every owner.
func (r *runner) readerText(kind string) string {
	if as := r.spec.Objects[kind].ReadAs; as != "" {
		return as
	}
	return "its owner"
}

// idle is a harmless request of the actor.
func (r *runner) idle(s session) (exchange, *problem) {
	p := r.logins[0].pattern
	if s.actor != nil {
		p = r.loginOf(s.actor)
	}
	return r.openLogin(s, p)
}

// look reads the object before the request.
func (r *runner) look(w *watch, kind string, params Params, marker string) *problem {
	res, prob := r.read(w.reader, kind, params)
	if prob != nil {
		return prob
	}
	if cannotJudge(res.status) {
		return &problem{title: "the object could not be read", global: true, reason: "Read failed before the attack", status: res.status}
	}
	if !res.shows(marker, params) {
		reason := "without it, a change cannot be noticed"
		if res.contains(marker) {
			reason = onlyInValue + "; let New put the marker in another field"
		}
		return &problem{title: "Read does not show the marker of a fresh " + kind, global: true, reason: reason, status: res.status}
	}
	w.before, w.marker, w.params = res, marker, params
	return nil
}

// lookAgain reads the object after the request.
func (r *runner) lookAgain(w *watch, kind string, params Params, marker string) *problem {
	failed := func(status int) *problem {
		return &problem{title: "the object could not be read back", reason: "Read failed after the attack", status: status}
	}
	res, prob := r.read(w.reader, kind, params)
	if prob != nil {
		return prob
	}
	if cannotJudge(res.status) {
		return failed(res.status)
	}
	if !res.shows(marker, params) {
		// The request may have ended the login of the reader. A new one tells.
		s, prob := r.signIn(w.reader.actor.Name, true)
		if prob != nil {
			return prob
		}
		if res, prob = r.read(s, kind, params); prob != nil {
			return prob
		}
		if cannotJudge(res.status) {
			return failed(res.status)
		}
		w.gone, w.expired = !res.shows(marker, params), true
	}
	w.after, w.deltaOnce, w.sortedOnce = res, nil, nil
	if changed(w.delta()) {
		clear(r.alive) // a GET can write too
	}
	return nil
}

// delta says, piece by piece, what changed between the two looks.
func (w *watch) delta() []string {
	if w.deltaOnce == nil {
		w.deltaOnce = w.findDelta()
	}
	return w.deltaOnce
}

func (w *watch) findDelta() []string {
	a, b := rawPieces(outcome{exchange: w.before}), rawPieces(outcome{exchange: w.after})
	if len(a) != len(b) {
		return []string{"longer or shorter"}
	}
	out := make([]string, len(a))
	for i := range a {
		out[i] = strconv.FormatBool(a[i] != b[i])
	}
	return out
}

// sorted says whether the two looks have other pieces, in whatever order. A list that comes from a
// map of Go has another order each time, and then a real change is never at the same place.
func (w *watch) sorted() []string {
	if w.sortedOnce == nil {
		a, b := rawPieces(outcome{exchange: w.before}), rawPieces(outcome{exchange: w.after})
		slices.Sort(a)
		slices.Sort(b)
		w.sortedOnce = []string{strconv.FormatBool(!slices.Equal(a, b))}
	}
	return w.sortedOnce
}

// onlyOrder reports whether the same pieces came in another order.
func (w *watch) onlyOrder() bool { return changed(w.delta()) && !changed(w.sorted()) }

func (w *watch) markerAt() int {
	return slices.IndexFunc(rawPieces(outcome{exchange: w.before}), func(p string) bool { return strings.Contains(p, w.marker) })
}

// near cuts the delta to the surroundings of the marker, always at the same
// distance. In a list that grows, only these pieces can be paired over the
// rounds.
func (w *watch) near(delta []string) []string {
	const reach = 12
	out := make([]string, 0, 2*reach+1)
	at := w.markerAt()
	for i := at - reach; i <= at+reach; i++ {
		inside := at >= 0 && i >= 0 && i < len(delta)
		out = append(out, strconv.FormatBool(inside && delta[i] == "true"))
	}
	return out
}

func changed(delta []string) bool {
	return len(delta) == 1 && delta[0] == "longer or shorter" || slices.Contains(delta, "true")
}

// attempt makes one request and says whether the object changed.
func (r *runner) attempt(pl plan, c cell) outcome {
	watched := pl.primary != "" && r.spec.Objects[pl.primary].Read != ""
	if !watched || c.allowed && !pl.pattern.writes() {
		out := r.request(pl, c, nil, nil)
		if !watched || out.problem != nil || out.same || out.untried || out.status >= 400 || out.proof(false) {
			return out
		}
		// An allowed read without a proof. Perhaps it changes something.
	}
	w := &watch{}
	out := r.request(pl, c, nil, w)
	out.seen = w
	if out.problem != nil || out.same || out.untried || c.allowed && out.status >= 400 {
		return out
	}
	switch {
	case w.changedForSure(out):
		out.changed = true
	case !changed(w.delta()):
	case w.expired:
		if !c.allowed {
			out.problem = &problem{title: "the login of the reader did not survive the attack",
				reason: "what Read shows with a new login cannot be compared"}
		}
	default:
		seen, prob := r.confirmChange(pl, c, w)
		out.changed = seen
		if !c.allowed {
			out.problem = prob
		}
	}
	return out
}

// changedForSure needs no control rounds.
func (w *watch) changedForSure(out outcome) bool {
	return w.gone || w.after.contains(out.marker)
}

// confirmChange is called when Read shows something else after the attack,
// although the marker is still there. A clock or a counter can do that too. So
// it repeats the attack on new objects, in turn with rounds in which the actor
// only opens LoginCheck, and looks for what changes in the first kind of round
// and never in the second.
//
// A change that happens once per account, such as a new follower, is not seen
// again. So before the change in first is put down to a clock, the same place
// must have changed without an attack too.
func (r *runner) confirmChange(pl plan, c cell, first *watch) (bool, *problem) {
	var fine, coarse, near, sorted [2][][]string // attacked, idle
	var idle []*watch
	for round := 1; round <= surely; round++ {
		for i := range 2 {
			// The order alternates, so that nothing with a period of two fits.
			side := (i + round + 1) % 2
			w := &watch{idle: side == 1}
			clear(r.alive) // both kinds of round sign in the same number of times
			out := r.request(pl, c, nil, w)
			if out.problem != nil {
				return false, out.problem
			}
			if out.same {
				return false, &problem{title: "the attack with an own and a foreign ID cannot be repeated",
					reason: "New returned the same value for both users in a later round"}
			}
			if side == 0 && w.changedForSure(out) {
				return true, nil
			}
			if w.idle {
				idle = append(idle, w)
				first.idles = idle
			}
			d := w.delta()
			fine[side] = append(fine[side], d)
			near[side] = append(near[side], w.near(d))
			coarse[side] = append(coarse[side], []string{strconv.FormatBool(changed(d))})
			sorted[side] = append(sorted[side], w.sorted())
		}
		if round%2 != 0 {
			continue
		}
		all, parts, bag := compare(coarse[0], coarse[1]), compare(fine[0], fine[1]), compare(sorted[0], sorted[1])
		// The pieces of a growing list cannot be paired over the rounds. That
		// does not matter if it never changes by itself.
		still := all == alike && coarse[0][0][0] == "false" && !varies(coarse[0], 0)
		// Nor does it matter in a list in random order, if nothing but its order ever changes. An
		// attack that sorts a list changes it more often than it changes by itself, and a few
		// rounds are not enough to tell.
		moved := [2]int{}
		for i, side := range coarse {
			for _, d := range side {
				if d[0] == "true" {
					moved[i]++
				}
			}
		}
		shuffled := bag == alike && sorted[0][0][0] == "false" && !varies(sorted[0], 0) &&
			round >= 8 && moved[1] > 0 && moved[0]-moved[1] <= 3
		if still || shuffled || parts == alike && bag == alike {
			if c.allowed || explains(idle, first) || r.changesByItself(pl, first) {
				return false, nil
			}
			return false, &problem{title: "the object changed after the first attack, but not when it was repeated",
				reason: "the attack may work once per account, such as sharing or following; check what the route does before it refuses"}
		}
	}
	if onlyAttacked(coarse[0], coarse[1]) || onlyAttacked(fine[0], fine[1]) || onlyAttacked(near[0], near[1]) || onlyAttacked(sorted[0], sorted[1]) {
		return true, nil
	}
	return false, &problem{title: "cannot tell whether the attack changed the object",
		reason: "what Read shows also changes without an attack; choose a Read that shows only this object, or give a list a fixed order"}
}

// onlyAttacked reports whether something changed in every attacked round and in no idle one. The
// opposite is no evidence: an attack does not stop a page from changing.
func onlyAttacked(attacked, idle [][]string) bool {
	n, ok := sameLen(attacked)
	m, same := sameLen(idle)
	if !ok || !same {
		return false
	}
	if n != m {
		return attacked[0][0] == "longer or shorter"
	}
	for i := range n {
		if !varies(attacked, i) && !varies(idle, i) && attacked[0][i] != "false" && idle[0][i] == "false" {
			return true
		}
	}
	return false
}

// explains reports whether every piece that changed in first also changed in
// one of the others. The others may show more objects, if Read is a list, so a
// piece is found by its distance from the start, the end or the marker.
func explains(others []*watch, first *watch) bool {
	// The objects of the first look may have left a list that shows only the newest ones.
	if first.onlyOrder() && slices.ContainsFunc(others, (*watch).onlyOrder) {
		return true
	}
	if !first.onlyOrder() && !slices.ContainsFunc(others, func(w *watch) bool { return changed(w.sorted()) }) {
		return false // something else is there, and the order alone does not explain it
	}
	delta := first.delta()
	if len(delta) == 1 {
		return slices.ContainsFunc(others, func(w *watch) bool { return len(w.delta()) == 1 && changed(w.delta()) })
	}
	at := first.markerAt()
	for i, d := range delta {
		if d == "true" && !slices.ContainsFunc(others, func(w *watch) bool {
			o := w.delta()
			for _, k := range []int{i, len(o) - len(delta) + i, w.markerAt() - at + i} {
				if k >= 0 && k < len(o) && o[k] == "true" {
					return true
				}
			}
			return false
		}) {
			return false
		}
	}
	return true
}

// lookPause is shorter in tests whose clocks count looks.
var lookPause = 30 * time.Millisecond

// changesByItself keeps looking at the object of the first attack for a little
// more than a second, so that a clock with seconds moves on.
func (r *runner) changesByItself(pl plan, first *watch) bool {
	const looks = 40
	var start exchange
	var seen []*watch
	for i := range looks + 1 {
		if i > 0 {
			time.Sleep(lookPause)
		}
		if _, prob := r.idle(first.actor); prob != nil {
			return false
		}
		res, prob := r.read(first.reader, pl.primary, first.params)
		if prob != nil || cannotJudge(res.status) || !res.shows(first.marker, first.params) {
			return false
		}
		if i == 0 {
			start = res
			continue
		}
		seen = append(seen, &watch{marker: first.marker, before: start, after: res})
		if explains(seen, first) {
			return true
		}
	}
	return false
}
