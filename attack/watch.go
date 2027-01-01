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
	gone    bool          // the marker is no longer there
	idles   []*watch      // the control rounds, if there were any
	expired bool          // the login of the reader ended; after comes from a new one
	pause   time.Duration // waited before the second look

	wordy bool // the attack changed letters, perhaps in a word that also changes by itself

	deltaOnce, sortedOnce []string    // the results of delta and sorted, which are asked for often
	wordsOnce             [2][]string // the same for bothWords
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
	if w.pause > 0 {
		sleep(w.pause)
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
	w.after, w.deltaOnce, w.sortedOnce, w.wordsOnce = res, nil, nil, [2][]string{}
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
	a, b := w.bothWords()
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
		a, b := w.bothWords()
		a, b = slices.Clone(a), slices.Clone(b)
		slices.Sort(a)
		slices.Sort(b)
		w.sortedOnce = []string{strconv.FormatBool(!slices.Equal(a, b))}
	}
	return w.sortedOnce
}

// onlyOrder reports whether the same pieces came in another order.
func (w *watch) onlyOrder() bool { return changed(w.delta()) && !changed(w.sorted()) }

func (w *watch) markerAt() int {
	before, _ := w.bothWords()
	return slices.IndexFunc(before, func(p string) bool { return strings.Contains(p, w.marker) })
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
	if watched && r.opensOnce(pl.primary) {
		if pl.pattern.writes() {
			return outcome{problem: &problem{title: "Read of " + pl.primary + " shows it only once", global: true,
				reason: "its code is used up then, so Read cannot tell whether an attack changed something; name another Read, or let somebody in who needs no code"}}
		}
		watched = false // for a page, the marker is enough
	}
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
// it repeats the attack; see repeat.
//
// A clock that moves on in steps, such as every 15.6 milliseconds on Windows, can keep time with
// the requests. Then it moves in every round with an attack and in no other one, or only
// in some. So before the result is a change or unknown, the page is looked at without an attack.
//
// A clock can also stand in one word with what the attack changed, as in "10-1700000000". So the
// parts of such a word are looked at one by one.
func (r *runner) confirmChange(pl plan, c cell, first *watch) (bool, *problem) {
	out := r.repeat(pl, c, first, 0)
	if out.problem != nil && out.decided || out.changed && (out.decided || out.noClock()) {
		return out.changed, out.problem
	}
	// The object of the first attack may have left a list that shows only the newest ones.
	last := out.attacked[len(out.attacked)-1]
	parts, sure := r.stillAlone(pl, last, out.inWords())
	switch {
	case sure && len(parts) > 0:
		first.wordy = last.letters(parts)
		return true, nil
	case len(parts) > 0 && !out.changed:
		return false, cannotTell()
	case out.decided:
		return out.changed, out.problem
	}
	alone, always := r.watchAlone(pl, last)
	if always {
		// Now the clock moves on in every round, also in those without an attack.
		out = r.repeat(pl, c, first, lookPause)
		if parts = out.inWords(); out.decided || !out.changed || len(parts) == 0 {
			return out.changed, out.problem
		}
		// Something else may have changed each time, such as a token, and a slower clock did not.
		last = out.attacked[len(out.attacked)-1]
		if parts, sure = r.stillAlone(pl, last, parts); sure && len(parts) > 0 {
			first.wordy = last.letters(parts)
			return true, nil
		}
		return false, cannotTell()
	}
	alone = append(alone, out.idle...)
	byItself := !slices.ContainsFunc(out.attacked, func(w *watch) bool { return changed(w.delta()) && !explains(alone, w) })
	switch {
	case out.changed && !byItself:
		return true, nil
	case !out.changed && byItself && explains(alone, first) && moves(out.attacked)-moves(out.idle) <= byChance:
		return false, nil
	}
	return false, cannotTell()
}

func cannotTell() *problem {
	return &problem{title: "cannot tell whether the attack changed the object",
		reason: "what Read shows also changes without an attack; choose a Read that shows only this object, or give a list a fixed order"}
}

// byChance is how many more rounds with an attack than without one may show a change that has
// nothing to do with the attack.
const byChance = 3

// moves counts the rounds in which something changed.
func moves(rounds []*watch) int {
	n := 0
	for _, w := range rounds {
		if changed(w.delta()) {
			n++
		}
	}
	return n
}

// repeated is the result of repeat.
type repeated struct {
	attacked, idle, inOrder []*watch
	decided                 bool // whatever the page does by itself
	changed                 bool
	problem                 *problem
}

// repeat repeats the attack on new objects, in turn with rounds in which the actor
// only opens LoginCheck, and looks for what changes in the first kind of round
// and never in the second.
//
// A change that happens once per account, such as a new follower, is not seen
// again. So before the change in first is put down to a clock, the same place
// must have changed without an attack too.
func (r *runner) repeat(pl plan, c cell, first *watch, pause time.Duration) (res repeated) {
	var fine, coarse, near, sorted [2][][]string // attacked, idle
	decided := func(changed bool, prob *problem) repeated {
		res.decided, res.changed, res.problem = true, changed, prob
		return res
	}
	for round := 1; round <= surely; round++ {
		for i := range 2 {
			// The order alternates, so that nothing with a period of two fits.
			side := (i + round + 1) % 2
			w := &watch{idle: side == 1, pause: pause}
			clear(r.alive) // both kinds of round sign in the same number of times
			out := r.request(pl, c, nil, w)
			if out.problem != nil {
				return decided(false, out.problem)
			}
			if out.same {
				return decided(false, &problem{title: "the attack with an own and a foreign ID cannot be repeated",
					reason: "New returned the same value for both users in a later round"})
			}
			if out.untried && c.code != "" {
				return decided(false, &problem{title: "the attack with a wrong code cannot be repeated", reason: "in a later round, no wrong code could be made; let New return longer codes"})
			}
			if side == 0 && w.changedForSure(out) {
				return decided(true, nil)
			}
			res.inOrder = append(res.inOrder, w)
			if w.idle {
				res.idle = append(res.idle, w)
				first.idles = res.idle
			} else {
				res.attacked = append(res.attacked, w)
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
		shuffled := bag == alike && sorted[0][0][0] == "false" && !varies(sorted[0], 0) &&
			round >= 8 && moves(res.idle) > 0 && moves(res.attacked)-moves(res.idle) <= byChance
		if still || shuffled || parts == alike && bag == alike {
			if round < surely && len(res.inWords()) > 0 {
				continue // perhaps by chance
			}
			if c.allowed || explains(res.idle, first) || r.changesByItself(pl, first, res.attacked[len(res.attacked)-1]) {
				return decided(false, nil)
			}
			return decided(false, &problem{title: "the object changed after the first attack, but not when it was repeated",
				reason: "the attack may work once per account, such as sharing or following; check what the route does before it refuses"})
		}
	}
	res.changed = onlyAttacked(coarse[0], coarse[1]) || onlyAttacked(fine[0], fine[1]) || onlyAttacked(near[0], near[1]) || onlyAttacked(sorted[0], sorted[1])
	if !res.changed {
		res.problem = cannotTell()
	}
	return res
}

// noClock reports whether what changed with each attack, and never without one, cannot be a clock.
// Either each attack added or removed the same number of words, or there is a piece that is the
// same before each round, or one that never moves on between two rounds.
func (res repeated) noClock() bool {
	var attacked, idle, before, after [][]string
	var grew, still []int
	for _, w := range res.inOrder {
		a, b := w.bothWords()
		before, after = append(before, a), append(after, b)
		if w.idle {
			idle, still = append(idle, w.delta()), append(still, len(b)-len(a))
		} else {
			attacked, grew = append(attacked, w.delta()), append(grew, len(b)-len(a))
		}
	}
	if grew[0] != 0 && len(slices.Compact(grew)) == 1 && !slices.ContainsFunc(still, func(n int) bool { return n != 0 }) {
		return true
	}
	if _, ok := sameLen(slices.Concat(before, after)); !ok {
		return false
	}
	for i := range before[0] {
		if varies(attacked, i) || varies(idle, i) || attacked[0][i] != "true" || idle[0][i] != "false" {
			continue
		}
		steady := true
		for n := 1; n < len(before); n++ {
			steady = steady && before[n][i] == after[n-1][i]
		}
		if steady || !varies(before, i) {
			return true
		}
	}
	return false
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
	moved := func(i int) bool {
		return slices.ContainsFunc(others, func(w *watch) bool {
			o := w.delta()
			for _, k := range []int{i, len(o) - len(delta) + i, w.markerAt() - at + i} {
				if k >= 0 && k < len(o) && o[k] == "true" {
					return true
				}
			}
			return false
		})
	}
	for i, d := range delta {
		if d == "true" && !moved(i) && !first.withRestOfTime(i, moved) {
			return false
		}
	}
	return true
}

// lookPause is shorter in tests whose clocks count looks. It is longer than the steps of the
// clock of any common system.
var lookPause = 30 * time.Millisecond

// looks is how often lookOn looks.
const looks = 40

// sleep is another one in tests that have a time of their own.
var sleep = time.Sleep

// changesByItself keeps looking at the object of the last attack for a little more than a second,
// so that a clock with seconds moves on, and reports whether that explains what changed in first.
func (r *runner) changesByItself(pl plan, first, last *watch) bool {
	var seen []*watch
	found := false
	r.lookOn(pl, last, func(w *watch) bool {
		seen = append(seen, w)
		found = explains(seen, first)
		return !found
	})
	return found
}

// watchAlone returns what changes without an attack in the same time. With always, the page
// showed something else each time, and there is no more to see.
func (r *runner) watchAlone(pl plan, last *watch) (seen []*watch, always bool) {
	const enough = 5
	always = true
	r.lookOn(pl, last, func(w *watch) bool {
		before := w.before
		if len(seen) > 0 {
			before = seen[len(seen)-1].after
		}
		always = always && changed((&watch{before: before, after: w.after}).delta())
		seen = append(seen, w)
		return !always || len(seen) < enough
	})
	return seen, always && len(seen) >= enough
}

// lookOn looks at the object of an earlier round again and again, and compares each look with the
// first of them. It ends early if see returns false, or if the object cannot be seen.
func (r *runner) lookOn(pl plan, round *watch, see func(*watch) bool) {
	var start exchange
	for i := range looks + 1 {
		if i > 0 {
			sleep(lookPause)
		}
		if _, prob := r.idle(round.actor); prob != nil {
			return
		}
		res, prob := r.read(round.reader, pl.primary, round.params)
		if prob != nil || cannotJudge(res.status) || !res.shows(round.marker, round.params) {
			return
		}
		if i == 0 {
			start = res
		} else if !see(&watch{marker: round.marker, before: start, after: res}) {
			return
		}
	}
}
