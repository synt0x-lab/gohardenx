package attack

import (
	"net/http"
	"slices"
	"time"

	"github.com/synt0x-lab/gohardenx/access"
)

// A login that is over, on each route that let its user in before. LoginCheck alone does not show that: an
// API next to the pages may look at the login in its own way.

// worked is a route that let an actor in.
type worked struct {
	plan    plan
	cell    cell
	proof   bool      // somebody who may use the route was recognized there
	sees    bool      // the answer had the text in Sees
	visitor []outcome // what a visitor without a login got
}

// rememberWorked keeps the best success of each actor: one that changed or showed the object. What belongs to a
// group has one of its own, because an application may look up the groups of a login apart from its user.
func (r *runner) rememberWorked(pl plan, got, turnedAway []success, proof bool) {
	if pl.coded || slices.ContainsFunc(pl.rule.Grants, func(g access.Grant) bool { return g.Who == access.WhoAnyone }) {
		return // somebody without a login may use it, and so may one whose login is over
	}
	var visitor []outcome
	for _, s := range turnedAway {
		if s.cell.name == Anonymous {
			visitor = append(visitor, s.out)
		}
	}
	type who struct {
		actor string
		user  bool // owns the object
	}
	best := map[who]success{}
	var all []who
	for _, s := range got {
		w := who{s.cell.name, slices.Contains(r.users, s.cell.owner)}
		old, there := best[w]
		if !there || !old.out.proof(pl.pattern.writes()) && s.out.proof(pl.pattern.writes()) {
			best[w] = s
		}
		if !there {
			all = append(all, w)
		}
	}
	for _, w := range all {
		s := best[w]
		r.worked = append(r.worked, worked{pl, s.cell, proof, s.out.contains(r.actor(w.actor).Sees), visitor})
	}
}

// workedFor returns the routes that let the actor in, but not the one that is left out.
func (r *runner) workedFor(a *Actor, without pattern) []worked {
	return slices.DeleteFunc(slices.Clone(r.worked), func(w worked) bool { return w.cell.name != a.Name || w.plan.pattern == without })
}

// overdue is a login that must have ended.
type overdue struct {
	id     string
	actor  *Actor
	login  session
	since  time.Time
	within time.Duration
	what   string            // such as "the logout"
	repeat string            // how the login ended
	route  string            // where the code ran that ended it
	unused map[string]string // why a GET route was not seen to let this login in before it ended
}

// enterAndUse signs in with a login that no other attack uses, and sends it to each GET route while it still
// works. An API may remember a login when it first sees it, and ask no more. It also shows that the route
// lets in this login, and not only others of the same user. A write is a real one, so it is sent only once,
// when the login is over. unused says why a GET route did not get so far.
func (r *runner) enterAndUse(a *Actor, routes []worked, not string) (n newLogin, unused map[string]string, prob *problem) {
	unused = map[string]string{}
	for {
		if n, prob = r.enterAlone(a, not); prob != nil {
			return n, unused, prob
		}
		ends, prob := r.useBefore(routes, n.session, unused)
		if prob != nil || ends == "" {
			return n, unused, prob
		}
		// A page may end the login, or give out another cookie and forget the old one. The next login does not go there.
		unused[ends] = "this page ended the login, or replaced it, so nothing shows that the end is why it refuses"
	}
}

// useBefore returns the route that ended the login, if one did.
func (r *runner) useBefore(routes []worked, login session, unused map[string]string) (ends string, prob *problem) {
	for _, w := range routes {
		route := w.plan.pattern.String()
		if w.plan.pattern.writes() || w.plan.request.Token.used() || unused[route] != "" {
			continue
		}
		// Nobody signs in for this, not even to read an object back: where a user has one session, that would end this one.
		out := r.request(w.plan, cell{name: Anonymous, owner: w.cell.owner, as: besideSession, overdue: &login}, nil, nil)
		if alive, _, prob := r.lives(login); prob != nil || !alive {
			return route, prob
		}
		if out.problem != nil || r.judgeAllowed(w.plan, w.cell, out) != nil {
			unused[route] = "it did not let this login in before either"
		}
	}
	return "", nil
}

// notJudgedEnd is called if the attack did not get so far that the routes could be tried. In a run that
// is only about them, this is the result. Otherwise a finding about the logout says it already, and the
// report says what it means for the routes.
func (r *runner) notJudgedEnd(routes []worked, a *Actor, what string, mine bool, prob problem) {
	if mine {
		if len(routes) > 0 {
			note(&r.report.endedUntried, "every route that "+a.Name+" may use, with a login from before "+what+": see the finding about it above")
		}
		return
	}
	prob.global = true
	for _, w := range routes {
		r.undecided(w.plan.pattern, prob, a.Name)
	}
}

// afterEnd judges LoginCheck, and then tries the login on each route. mine says whether this run is also about the
// route in e. If LoginCheck still lets the login in, that is one cause and one finding. A run that is only
// about single routes needs evidence on each of them, and tries them all the same.
func (r *runner) afterEnd(e ending, end afterwards, mine bool, routes []worked, o overdue) {
	over := end.prob == nil && !end.still && r.getsAlong(o.actor)
	if mine {
		r.judgeEnd(e, end, func() bool { return over })
	}
	switch {
	case over || end.still && r.only != nil && end.prob == nil:
		r.attackOverdue(routes, o)
	case end.prob != nil:
		r.notJudgedEnd(routes, o.actor, e.what, mine, *end.prob)
	case end.still:
		r.notJudgedEnd(routes, o.actor, e.what, mine, problem{})
	default:
		r.notJudgedEnd(routes, o.actor, e.what, mine, problem{title: "nobody gets in after " + e.what, status: end.status,
			reason: "the application is broken for everybody, so this shows nothing"})
	}
}

// attackOverdue sends the login once to each route, when Within is over. A write is a real one, so it is not
// repeated until then.
func (r *runner) attackOverdue(routes []worked, o overdue) {
	if len(routes) == 0 {
		return
	}
	if d := o.within - now().Sub(o.since); d > 0 {
		sleep(d)
	}
	var held []worked
	for _, w := range routes {
		// What ran in place of a defence when the login ended is why the route lets it in.
		r.report.ran[onSession].add(w.plan.pattern.String(), r.report.ran[onSession][o.route])
		if w.plan.request.Token.used() {
			note(&r.report.endedUntried, w.plan.pattern.String()+" after "+o.what+": the request needs a CSRF token")
			continue
		}
		switch route := w.plan.pattern; {
		case !r.judgeOverdue(w, o):
		case o.unused[route.String()] != "":
			note(&r.report.endedUntried, route.String()+" after "+o.what+": "+o.unused[route.String()])
		default:
			held = append(held, w)
		}
	}
	if len(held) == 0 {
		return
	}
	if !r.getsAlong(o.actor) {
		// Somewhere on the way, the application began to refuse everybody.
		r.notJudgedEnd(held, o.actor, o.what, false, problem{title: "nobody gets in at the end of the attacks after " + o.what,
			reason: "the refusals may have another reason than the login, such as a lock or a limit"})
		return
	}
	for _, w := range held {
		r.report.hold(w.plan.pattern.String(), !w.proof)
	}
}

// judgeOverdue tries one route, with a fresh object, and reports whether it turned the login away.
func (r *runner) judgeOverdue(w worked, o overdue) bool {
	p := w.plan.pattern
	clear(r.alive)
	out := r.attempt(w.plan, cell{name: Anonymous, owner: w.cell.owner, as: onSession, overdue: &o.login})
	away := r.turnsAway(out, Anonymous) || r.turnsAway(out, o.actor.Name) || len(w.visitor) > 0 && equalsRefusal(out, w.visitor)
	f := proven(o.id, p.String())
	switch {
	case out.problem != nil:
		r.undecided(p, *out.problem, o.actor.Name)
		return false
	case out.changed:
		f.evidence = "the object was changed or gone when " + r.readerText(w.plan.primary) + " read it back"
	case out.sawMarker:
		f.evidence = "the response contained the unique marker of the object"
	case out.sawText:
		f.evidence, f.byShows = provenByShows, true
	case !p.writes() && w.sees && !away && out.contains(o.actor.Sees):
		f.evidence = "the response contained the text in Sees"
	case cannotJudge(out.status):
		r.undecided(p, problem{title: "the attack ended in an error", status: out.status,
			reason: "with a login from before " + o.what + "; a server error, a timeout or a rate limit is not a refusal"}, o.actor.Name)
		return false
	case !away:
		r.undecided(p, problem{title: "cannot tell success from refusal", status: out.status,
			reason: "with a login from before " + o.what + ", the answer is not an error, and it is neither the login page nor one of Spec.Refusals; " +
				"set Request.Shows to a text that only a successful response has"}, o.actor.Name)
		return false
	default:
		return r.becauseOfLogin(w, o, out)
	}
	f.evidence += ". This was with a login from before " + o.what
	if o.within > 0 {
		f.evidence += ", and later than Within allows, which is " + o.within.String()
	}
	if o.id == afterLogout {
		f.news = "a login from before the logout is tried on each route since " + ninthRelease + ", so a test that was green before can fail now"
	}
	f.repeat = o.repeat + ", then " + p.String() + " with the same login (credentials omitted)"
	r.report.add(f, o.actor.Name, "", out.status)
	return false
}

// becauseOfLogin makes sure that the login is why the request was refused. A 401 and the page for visitors say so.
// Any other error can have another reason, such as a limit, so a login that works must get through now.
func (r *runner) becauseOfLogin(w worked, o overdue, out outcome) bool {
	if out.status < 400 || out.status == http.StatusUnauthorized {
		return true
	}
	clear(r.alive)
	c := w.cell
	c.as = besideSession
	now := r.attempt(w.plan, c)
	if now.problem == nil && r.judgeAllowed(w.plan, c, now) == nil {
		return true
	}
	note(&r.report.endedUntried, w.plan.pattern.String()+" after "+o.what+": it now refuses a login that works, too")
	return false
}

// attackExpire looks whether a login works when its time is over.
func (r *runner) attackExpire(s Session, a *Actor) {
	p := r.loginOf(a)
	routes := r.workedFor(a, p)
	if s.Expire == nil {
		return
	}
	mine := r.watched(p)
	if !mine && len(routes) == 0 {
		return
	}
	n, unused, prob := r.enterAndUse(a, routes, "Expire would end the login of the other attacks too. It was not called. Let Login sign in anew each time, or leave Expire empty")
	if prob == nil {
		prob = r.call("Expire", p.String(), s.Expire, a)
	}
	if prob != nil {
		if mine {
			r.undecided(p, *prob, a.Name)
		}
		r.notJudgedEnd(routes, a, "Expire", mine, *prob)
		return
	}
	since := now()
	clear(r.alive) // the other logins of the user are over, too
	end := r.watchEnd(func(int) string { return p.String() }, s.Within, []func() (bool, int, *problem){func() (bool, int, *problem) { return r.livesOn(n.session) }})[0]
	repeat := "Expire for " + a.user()
	r.afterEnd(ending{id: afterExpire, route: p, actor: a.Name, what: "Expire", within: s.Within, advised: true,
		evidence: "Expire returned no error, and " + p.String() + " still shows the text in Sees to a login from before; compare the end of the login with the time in each request",
		repeat:   p.String() + " as " + a.Name + ", with a login from before Expire"}, end, mine, routes,
		overdue{id: afterExpire, actor: a, login: n.session, since: since, within: s.Within, what: "Expire", repeat: repeat, route: p.String(), unused: unused})
}

// enterAlone signs in with a login that no other attack uses, and makes sure that it works.
func (r *runner) enterAlone(a *Actor, not string) (newLogin, *problem) {
	first, prob := r.enter(a, a.Name)
	if prob != nil {
		return first, prob
	}
	n, prob := r.enterApart(a, a.Name, not, first.creds)
	if prob == nil {
		prob = r.livesTwice(n)
	}
	return n, prob
}

// sayOverdueUntried lists the routes that no actor of Sessions may use. Nobody tried a login that is over there.
func (r *runner) sayOverdueUntried() {
	var tried, all []string
	for _, w := range r.worked {
		route := w.plan.pattern.String()
		note(&all, route)
		if slices.ContainsFunc(r.spec.Sessions, func(s Session) bool {
			return (s.Logout != "" || s.Expire != nil) && r.sessionActor(s).Name == w.cell.name
		}) {
			note(&tried, route)
		}
	}
	if len(tried) == 0 {
		return // the report says already that no login was watched
	}
	for _, route := range all {
		if !slices.Contains(tried, route) {
			note(&r.report.endedOthers, route)
		}
	}
}
