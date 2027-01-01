package attack

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
)

// A session cookie with a value that the application never gave. An application that only asks whether there is
// a cookie lets everybody in, and so does one that takes an unknown session for a user without a name.

// InvalidSession is the name of a visitor who sends a session cookie with an invented value. Reports use it, and an
// Exception can have it among its Actors. No actor can have this name.
const InvalidSession = "invalid session"

// invented is a visitor's session cookie, or several that an actor has together. The real values are not kept.
type invented struct {
	names []string
	auth  Auth
}

func (in invented) String() string { return "the cookie " + strings.Join(in.names, " and ") }

// refusedVisit is a route that refused a visitor without a login, and let somebody else in.
type refusedVisit struct {
	plan  plan
	cell  cell    // of the visitor
	proof bool    // somebody who may use the route was recognized there
	out   outcome // what the visitor got
}

// inventSessions makes a value for each session cookie that findSessionCookies has recognized. The actors have
// brought all with them. If two have different values for a cookie, what these begin with stays.
func (r *runner) inventSessions(brought []map[string]string) {
	var done []string
	for _, cookies := range brought {
		names := sortedKeys(cookies)
		if key := strings.Join(names, ";"); len(names) == 0 || slices.Contains(done, key) {
			continue
		} else {
			done = append(done, key)
		}
		header := http.Header{}
		var parts []string
		for _, name := range names {
			another := ""
			var real []string
			for _, other := range brought {
				if v := other[name]; v != "" {
					real = append(real, v)
					if v != cookies[name] && another == "" {
						another = v
					}
				}
			}
			value := inventID(cookies[name], another)
			for i := 0; i < 100 && slices.Contains(real, value); i++ {
				value = inventID(cookies[name], another)
			}
			if slices.Contains(real, value) {
				value = newMarker() // the users may have every value of this form
			}
			parts = append(parts, name+"="+value)
		}
		header.Set("Cookie", strings.Join(parts, "; "))
		r.invented = append(r.invented, invented{names, withHeader(header)})
	}
}

// beforeInvented is another one in tests, to tell these requests from those before.
var beforeInvented = func(*report) {}

// attackInvented comes after all other attacks: the application may answer an invented session with a lock or a
// limit, or end other sessions. So it cannot change what they find.
func (r *runner) attackInvented() {
	beforeInvented(r.report)
	clear(r.alive)
	if len(r.visits) == 0 {
		return
	}
	r.report.inventedNone = len(r.invented) == 0
	for _, in := range r.invented {
		r.attackWith(in)
	}
}

// strangeAnswer is an answer to an invented session that was no error, and is not judged yet.
type strangeAnswer struct {
	refusedVisit
	out outcome
}

func (r *runner) attackWith(in invented) {
	groups := make([][]outcome, len(r.logins)) // what an invented session gets on each LoginCheck
	ask := func() {
		r.kind = besideSession
		defer func() { r.kind = "" }()
		for i, l := range r.logins {
			if res, prob := r.openLogin(session{auth: in.auth}, l.pattern); prob == nil && !cannotJudge(res.status) {
				groups[i] = append(groups[i], outcome{exchange: res, path: l.pattern.path})
			}
		}
	}
	ask()
	ask()
	var open []strangeAnswer
	stopped := false
	for _, t := range r.visits {
		p := t.plan.pattern
		if stopped || t.plan.request.Token.used() {
			note(&r.report.inventedUntried, p.String())
			continue
		}
		c := t.cell
		c.as, c.invented = onInvented, &in
		var out outcome
		if p.writes() {
			out = r.attempt(t.plan, c) // what it changes is evidence, too
		} else {
			out = r.request(t.plan, c, nil, nil)
		}
		evidence := out.problem == nil && (out.changed || out.sawMarker || out.sawText)
		if !evidence && !cannotJudge(out.status) && !r.someoneGetsIn() {
			// The application now refuses everybody, for example because of too many wrong passwords.
			stopped = true
			note(&r.report.inventedUntried, p.String())
			continue
		}
		switch {
		case out.problem != nil: // it worked before, so an earlier attack may have changed something
			note(&r.report.inventedUntried, p.String())
		case evidence:
			r.letsIn(t, in, out)
		case cannotJudge(out.status):
			if r.failsAnyway(in, out.status) || r.request(t.plan, withoutCookie(t.cell), nil, nil).status == out.status {
				note(&r.report.inventedFailed, fmt.Sprintf("%s: %d", p, out.status))
				stopped = out.status == http.StatusTooManyRequests
				continue
			}
			r.undecided(p, problem{title: "the attack ended in an error", status: out.status,
				reason: "with an invented value in " + in.String() + ", and without it, the page does not fail like this; a server error, a timeout or a rate limit is not a refusal"}, InvalidSession)
		case out.status >= 400:
			r.report.hold(p.String(), !t.proof)
		case r.isRefusal(out, Anonymous), equalsRefusal(out, []outcome{t.out}):
			r.report.hold(p.String(), false)
		default:
			open = append(open, strangeAnswer{t, out})
		}
	}
	if len(open) == 0 {
		return
	}
	ask() // a clock on the page then shows up as a difference
	for _, a := range open {
		p := a.plan.pattern
		if slices.ContainsFunc(r.logins, func(l *login) bool {
			group := groups[slices.Index(r.logins, l)]
			return r.refusesInvented(l, group, open) && equalsRefusal(a.out, group)
		}) {
			r.report.hold(p.String(), false)
			continue
		}
		r.undecided(p, problem{title: "cannot tell success from refusal", status: a.out.status,
			reason: "with an invented value in " + in.String() + ", the answer is not an error, and it is neither the login page nor one of Spec.Refusals; " +
				"set Request.Shows to a text that only a successful response has, here and for LoginCheck"}, InvalidSession)
	}
}

// refusesInvented reports whether what LoginCheck answers to an invented session turns somebody away. A redirect
// does, because LoginCheck shows a user on a page of its own. A page may also greet a user without a name.
// So it must lack the text in Shows, or be the same as at another address.
func (r *runner) refusesInvented(l *login, group []outcome, open []strangeAnswer) bool {
	if len(group) < 2 || slices.ContainsFunc(group, func(o outcome) bool {
		return o.status >= 400 || slices.ContainsFunc(r.spec.Actors, func(a Actor) bool { return o.contains(a.Sees) })
	}) {
		return false
	}
	if isRedirect(group[0].status) {
		return true
	}
	if shows := r.requestFor(l.pattern).Shows; shows != "" {
		return !slices.ContainsFunc(group, func(o outcome) bool { return o.contains(shows) })
	}
	if slices.Contains([]string{"", "[]", "{}", "null"}, strings.TrimSpace(group[0].body)) {
		return false // two empty lists are the same too
	}
	return slices.ContainsFunc(open, func(a strangeAnswer) bool {
		return a.out.path != l.pattern.path && equalsRefusal(a.out, group)
	})
}

// someoneGetsIn reports whether some user can still sign in. Otherwise a refusal proves nothing.
func (r *runner) someoneGetsIn() bool {
	r.kind = besideSession
	defer func() { r.kind = "" }()
	return slices.ContainsFunc(r.spec.Actors, func(a Actor) bool {
		_, prob := r.signIn(a.Name, false)
		return prob == nil
	})
}

// failsAnyway reports whether a LoginCheck fails in the same way with an invented session. Then the application
// does so for every one, and that is no finding about a route.
func (r *runner) failsAnyway(in invented, status int) bool {
	r.kind = besideSession
	defer func() { r.kind = "" }()
	return slices.ContainsFunc(r.logins, func(l *login) bool {
		res, prob := r.openLogin(session{auth: in.auth}, l.pattern)
		return prob == nil && res.status == status
	})
}

// withoutCookie is the visitor without a cookie. This is no attack, but a question that the application must be able to answer.
func withoutCookie(c cell) cell {
	c.as = besideSession
	return c
}

// letsIn reports the finding.
func (r *runner) letsIn(t refusedVisit, in invented, out outcome) {
	p := t.plan.pattern
	f := proven(visitorGetsIn, p.String())
	f.by, f.what = onInvented, out.did(p)
	what, since := "the response contained the unique marker of the object", eighthRelease
	switch {
	case out.changed:
		what = "the object was changed or gone when " + r.readerText(t.plan.primary) + " read it back"
	case !out.sawMarker:
		what, f.byShows = provenByShows, true
	}
	if p.writes() {
		since = ninthRelease
	}
	f.evidence = what + ". This was with an invented value in " + in.String()
	f.news = "a visitor with an invented session cookie is new in " + since + ", so a test that was green before can fail now"
	f.repeat = fmt.Sprintf("%s as a visitor, with an invented value in %s (credentials omitted)", p, in)
	r.report.add(f, InvalidSession, "", out.status)
}
