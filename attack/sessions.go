package attack

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/synt0x-lab/gohardenx/access"
)

// Session describes one kind of login, such as a session cookie or a bearer token. Use keyed
// literals: more fields may be added.
//
// What a user does with their own login is a route. What somebody else does to it is a function.
// If a route needs more than its address, such as a body or a CSRF token, that stands in
// Spec.Requests. The routes may be in Spec.LeftOut, because an ordinary attack on them would end
// the logins of the other attacks.
//
// These attacks run after all others, and look only at LoginCheck. There are two exceptions. TakeRole looks at
// the GET routes that a rule keeps for this role alone. After Logout and after Expire, the same login is
// also sent once to each route that let Actor in before, with a fresh object. That includes routes that
// write. The GET routes get it once before, too, because an application may remember a login that it has seen.
// Before each of them, GoHardenX waits until the login is a little more than one second old, because many
// applications store times in seconds.
type Session struct {
	// Actor is the name of the actor whose kind of login this is. Empty is the first in Actors.
	Actor string
	// Logout is the route that ends the login it is sent with. Login of the actor must then
	// sign in anew each time. If it returns the same login again, such as a fixed API token,
	// nothing is sent, because that would end the login of the other attacks too.
	//
	// Every answer without an error counts as a logout. If the route can also answer with a page that
	// asks once more, set Request.Shows.
	Logout string
	// EndOthers is a route, such as a change of the password, that ends all other logins of the
	// user. Set it only if the application promises that.
	EndOthers string
	// SignIn is the route of the login form. Its request signs in as Actor, so Spec.Requests needs
	// the name and the password in its Body. The attack signs in up to five times, most of them with a cookie
	// that was known before, and also opens the form if Routes has a GET at the same address. If
	// that gives no session, it opens the other GET routes as a visitor, but none in LeftOut.
	//
	// If the login has a second step, this request does not sign in completely. Then let Actor be one who
	// has only done the first step, or leave SignIn empty.
	SignIn string
	// NewUser creates a user with the role of Actor that no other attack uses, and returns it
	// with User, Login, LoginCheck and Sees. EndOthers, Disable and TakeRole need it, and each
	// calls it once in a run, so up to three times. Prove and ProveRoutes run several times.
	//
	// name is new in each call: "ghx" and 12 lower-case letters and digits. Use it where the
	// application wants a unique name, such as name + "@example.test". Nothing removes the user.
	// The report does not show it, and says "a new user like" Actor.
	//
	// Sees should be a text that stays if the account is disabled or the password changes. If
	// LoginCheck then answers with a page that GoHardenX does not know, the attack is INCONCLUSIVE.
	//
	// If the new user cannot sign in, or LoginCheck does not show Sees, that attack is
	// INCONCLUSIVE, and Disable, TakeRole or the route is not called.
	NewUser func(name string) (Actor, error)
	// Disable disables or deletes the account, in the way an administrator does. Call the
	// service of the application. A change of the database alone may miss what ends the logins.
	// user is Actor.User of the new user, which is the Name if User is empty.
	Disable func(user string) error
	// TakeRole takes the role away from the user, in the same way.
	TakeRole func(user string) error
	// Expire makes every login of the user run out, as time would: move the clock of the application, or
	// change the end that the session has in the database. Do not delete the session, because that is a
	// logout. A new login must work afterwards. user is Actor.User of Actor, and not a new one, so Expire
	// needs no NewUser. Login must sign in anew each time, as for Logout.
	Expire func(user string) error
	// Within is how long a login may live on, for an application that caches logins. The
	// default is 0: it must end at once. The longest is one minute.
	Within time.Duration
}

const longestWithin = time.Minute

// secondsPass is longer than the unit in which tokens and databases often store a time. Two JWTs of
// one second can be the same byte by byte. A login of the same second as a change can also be
// taken for a later one.
const secondsPass = 1100 * time.Millisecond

// now is another one in tests that have a time of their own, as sleep is.
var now = time.Now

// invalidSession says what is wrong with an entry of Spec.Sessions, or nothing.
func (r *runner) invalidSession(at int) string {
	s := r.spec.Sessions[at]
	a := r.sessionActor(s)
	if a == nil {
		return "Actor names an unknown actor"
	}
	for _, other := range r.spec.Sessions[:at] {
		if r.sessionActor(other) == a {
			return "another entry is about " + a.Name + " already"
		}
	}
	for _, f := range []struct{ field, route string }{{"Logout", s.Logout}, {"EndOthers", s.EndOthers}, {"SignIn", s.SignIn}} {
		if f.route == "" {
			continue
		}
		p, err := parsePattern(f.route)
		if err != nil || p.method == "" {
			return f.field + " must be a method and a path, such as \"POST /logout\""
		}
		if !r.isListed(p) {
			return f.field + " names a route that Routes does not list: " + p.String()
		}
	}
	if p, err := parsePattern(s.SignIn); err == nil && slices.ContainsFunc(r.spec.Sessions[:at], func(other Session) bool {
		q, err := parsePattern(other.SignIn)
		return err == nil && q == p
	}) {
		return "another entry has the same SignIn, and its request can sign in only one of the two actors"
	}
	needed := s.EndOthers != "" || s.Disable != nil || s.TakeRole != nil
	switch {
	case needed && s.NewUser == nil:
		return "EndOthers, Disable and TakeRole need NewUser, so that no other attack loses its user"
	case !needed && s.NewUser != nil:
		return "NewUser is not used without EndOthers, Disable or TakeRole"
	case s.TakeRole != nil && a.Role == "":
		return "TakeRole needs an Actor with a Role"
	case s.Within < 0 || s.Within > longestWithin:
		return "Within must be between 0 and one minute"
	}
	return ""
}

// isListed reports whether Routes has the route, perhaps without a method.
func (r *runner) isListed(p pattern) bool {
	return slices.ContainsFunc(r.spec.Routes, func(s string) bool {
		q, err := parsePattern(s)
		return err == nil && (q == p || q == p.withMethod(""))
	})
}

// sessionActor returns the actor of an entry, or nil.
func (r *runner) sessionActor(s Session) *Actor {
	if s.Actor == "" && len(r.spec.Actors) > 0 {
		return &r.spec.Actors[0]
	}
	return r.actor(s.Actor)
}

// notTried returns the IDs of attacks that nothing in Sessions, Requests, Rules, Hosts, Races or Log asks for.
func (s Spec) notTried() []string {
	var out []string
	for id, wanted := range map[string]func(Session) bool{
		afterLogout:   func(s Session) bool { return s.Logout != "" },
		afterDisable:  func(s Session) bool { return s.Disable != nil },
		afterTakeRole: func(s Session) bool { return s.TakeRole != nil },
		afterOthers:   func(s Session) bool { return s.EndOthers != "" },
		afterExpire:   func(s Session) bool { return s.Expire != nil },
		keptSession:   func(s Session) bool { return s.SignIn != "" },
	} {
		if !slices.ContainsFunc(s.Sessions, wanted) {
			out = append(out, id)
		}
	}
	if len(s.accountForms()) == 0 {
		out = append(out, knownAccount)
	}
	links := false
	for _, rule := range s.Rules {
		_, ok := linkOf(rule)
		links = links || ok
	}
	if !links {
		out = append(out, withoutRightCode, foreignCode)
	}
	if len(s.Hosts) == 0 {
		out = append(out, foreignHostAnswered)
	}
	if len(s.Races) == 0 {
		out = append(out, limitOverrun)
	}
	if s.Log == nil {
		out = append(out, secretInLog)
	}
	if s.Target.server == nil || s.skipReason(SlowClients) != "" {
		out = append(out, slowHeaders, slowBody, slowAnswer, idleClient)
	}
	return out
}

// attackSessions runs last. Each attack signs in on its own, and a logout comes after those that have a
// user of their own. The very last one sends wrong passwords, and may lock an account.
// Only attackInvented comes after it.
func (r *runner) attackSessions() {
	r.kind = besideSession
	defer func() { r.kind = "" }()
	r.known = map[string]credentials{}
	for i := range r.spec.Actors {
		a := &r.spec.Actors[i]
		if s, ok := r.last[a.Name]; ok {
			if c, prob := r.credentialsOf(a, s.auth); prob == nil {
				r.known[a.Name] = c
			}
		}
	}
	if r.only == nil {
		r.sayNotWatched()
		r.sayNoAccountIn()
		r.sayOverdueUntried()
	}
	for _, attack := range []func(Session, *Actor){r.attackEndOthers, r.attackDisable, r.attackTakeRole, r.attackSignIn, r.attackLogout, r.attackExpire} {
		for _, s := range r.spec.Sessions {
			attack(s, r.sessionActor(s))
			r.readLog()
		}
	}
	for _, p := range r.spec.accountForms() {
		r.attackAccounts(p)
	}
}

// watched begins an attack whose findings belong to the route, unless this run is about others.
func (r *runner) watched(p pattern) bool {
	if r.only != nil && !r.only[p.String()] {
		return false
	}
	note(&r.report.attacked, p.String())
	note(&r.report.bySession, r.registeredAs(p))
	return true
}

// registeredAs returns the route as Routes, and so LeftOut, has it: perhaps without a method.
func (r *runner) registeredAs(p pattern) string {
	name := p.String()
	for _, s := range r.spec.Routes {
		switch q, err := parsePattern(s); {
		case err != nil:
		case q == p:
			return p.String()
		case q == p.withMethod(""):
			name = q.String()
		}
	}
	return name
}

// credentials are what Auth added to a request, kept so that exactly the same can be sent again.
type credentials struct {
	header http.Header
	query  url.Values
}

// credentialsOf asks for the credentials once, on a request like that for LoginCheck.
func (r *runner) credentialsOf(a *Actor, auth Auth) (credentials, *problem) {
	p := r.loginOf(a)
	scheme, host := r.spec.Target.origin(p)
	req, err := http.NewRequest(p.method, scheme+"://"+host+p.fill(r.requestFor(p).Params), nil)
	if err != nil {
		return credentials{}, &problem{title: "the request cannot be built", reason: "LoginCheck is not valid in a URL"}
	}
	if err := auth(req); err != nil {
		return credentials{}, &problem{title: "the credentials could not be added", global: true, reason: explain("Auth returned an error", err)}
	}
	return credentials{req.Header, req.URL.Query()}, nil
}

// auth adds the credentials to another request.
func (c credentials) auth(req *http.Request) error {
	for k, v := range c.header {
		req.Header[k] = slices.Clone(v)
	}
	if len(c.query) > 0 {
		q := req.URL.Query()
		for k, v := range c.query {
			q[k] = v
		}
		req.URL.RawQuery = q.Encode()
	}
	return nil
}

// credential names one part of the credentials.
type credential struct{ in, name string }

func (c credential) String() string {
	if c.in == "header" {
		return c.name
	}
	return c.in + " " + c.name
}

// parts returns the values of each cookie, header and parameter.
func (c credentials) parts() map[credential]string {
	out := map[credential]string{}
	for name, v := range c.header {
		if name != "Cookie" {
			out[credential{"header", name}] = strings.Join(v, "\n")
			continue
		}
		for _, line := range v {
			for part := range strings.SplitSeq(line, ";") {
				key, value, _ := strings.Cut(strings.TrimSpace(part), "=")
				out[credential{"cookie", key}] += value + "\n"
			}
		}
	}
	for name, v := range c.query {
		out[credential{"parameter", name}] = strings.Join(v, "\n")
	}
	return out
}

// only returns the credentials without the parts that are not wanted.
func (c credentials) only(want func(credential) bool) credentials {
	out := credentials{http.Header{}, url.Values{}}
	for name, v := range c.header {
		if name != "Cookie" {
			if want(credential{"header", name}) {
				out.header[name] = v
			}
			continue
		}
		var kept []string
		for _, line := range v {
			for part := range strings.SplitSeq(line, ";") {
				if key, _, _ := strings.Cut(strings.TrimSpace(part), "="); want(credential{"cookie", key}) {
					kept = append(kept, strings.TrimSpace(part))
				}
			}
		}
		if len(kept) > 0 {
			out.header.Set("Cookie", strings.Join(kept, "; "))
		}
	}
	for name, v := range c.query {
		if want(credential{"parameter", name}) {
			out.query[name] = v
		}
	}
	return out
}

// newLogin is a login that no other attack uses.
type newLogin struct {
	session
	who   string // in the report
	creds credentials
	again credentials // what Auth added when it was asked once more
	at    time.Time
}

func (r *runner) enter(a *Actor, who string) (newLogin, *problem) {
	fail := func(reason string) (newLogin, *problem) {
		return newLogin{}, &problem{title: who + " could not sign in", reason: reason}
	}
	auth, err := a.Login()
	if err != nil {
		return fail(explain("Login returned an error", err))
	}
	if auth == nil {
		return fail("Login returned neither credentials nor an error")
	}
	n := newLogin{who: who, at: now()}
	var prob *problem
	if n.creds, prob = r.credentialsOf(a, auth); prob == nil {
		n.again, prob = r.credentialsOf(a, auth)
	}
	n.session = session{actor: a, auth: n.creds.auth}
	return n, prob
}

// askLogin opens LoginCheck, and reports whether it shows the text in Sees. A page that turns somebody
// away may show it too, so one from Spec.Refusals is no sign of life.
func (r *runner) askLogin(s session) (outcome, bool, *problem) {
	res, prob := r.idle(s)
	out := outcome{exchange: res, path: r.loginOf(s.actor).path}
	if prob == nil && cannotJudge(res.status) {
		prob = &problem{title: "LoginCheck ended in an error", status: res.status,
			reason: "a server error, a timeout or a rate limit does not say whether the login still works"}
	}
	if prob != nil {
		return out, false, prob
	}
	return out, res.contains(s.actor.Sees) && !r.turnsAway(out, s.actor.Name), nil
}

// lives reports whether LoginCheck knows the login.
func (r *runner) lives(s session) (bool, int, *problem) {
	out, in, prob := r.askLogin(s)
	return in, out.status, prob
}

// livesOn is lives for a login that should have ended. A page without the text in Sees does not
// prove that it did: the account may only have another name now.
func (r *runner) livesOn(s session) (bool, int, *problem) {
	out, in, prob := r.askLogin(s)
	if prob == nil && !in && !r.turnsAway(out, s.actor.Name) {
		prob = &problem{title: "cannot tell whether a login still works", status: out.status,
			reason: "LoginCheck answered without an error and without the text in Sees, and not as it answers a visitor; " +
				"if this page turns the login away, name it in Spec.Refusals; if the account only looks different now, use a text in Sees that stays"}
	}
	return in, out.status, prob
}

// turnsAway reports whether the answer is known to let nobody in: an error, a redirect to the login
// page, what a visitor gets on LoginCheck, or a page from Spec.Refusals. The visitor is asked once more
// for that, which is no part of the attack.
func (r *runner) turnsAway(out outcome, actor string) bool {
	kind := r.kind
	r.kind = besideSession
	defer func() { r.kind = kind }()
	return out.status >= 400 || r.redirectsToLogin(out) || r.isRefusal(out, actor)
}

// livesTwice makes sure that the login works, and not only once. It first waits until the login is
// older than what a time in seconds can tell apart. The other order would miss an application that
// remembers a login for a second.
func (r *runner) livesTwice(n newLogin) *problem {
	if d := secondsPass - now().Sub(n.at); d > 0 {
		sleep(d)
	}
	for i := range 2 {
		alive, status, prob := r.lives(n.session)
		if prob != nil {
			return prob
		}
		if !alive {
			reason := "LoginCheck does not show the text in Sees, so a refusal afterwards would prove nothing"
			if i > 0 {
				reason = "LoginCheck shows the text in Sees only once for the same login, so a refusal afterwards would prove nothing"
			}
			return &problem{title: "the login of " + n.who + " is not alive", reason: reason, status: status}
		}
	}
	return nil
}

// same reports whether the login is another one than one that was there before. What counts is
// whether the parts that are new are needed: a fixed token next to a new random cookie is the same
// login. A part that changes with each request proves nothing, so it counts as not new.
func (r *runner) same(n newLogin, other credentials) (bool, *problem) {
	mine, again, theirs := n.creds.parts(), n.again.parts(), other.parts()
	shared := n.creds.only(func(c credential) bool {
		v, there := theirs[c]
		return there && v == mine[c] || again[c] != mine[c]
	})
	switch len(shared.parts()) {
	case len(mine):
		return true, nil
	case 0:
		return false, nil
	}
	alive, _, prob := r.lives(session{actor: n.actor, auth: shared.auth})
	return alive, prob
}

// enterApart signs in until the login is another one. Two tokens can only be the same by chance if
// they are from the same second.
func (r *runner) enterApart(a *Actor, who, not string, other credentials) (newLogin, *problem) {
	for try := range 2 {
		if try > 0 {
			sleep(secondsPass)
		}
		n, prob := r.enter(a, who)
		if prob != nil {
			return n, prob
		}
		same, prob := r.same(n, other)
		if prob != nil || !same {
			return n, prob
		}
	}
	return newLogin{}, &problem{title: "two logins of " + who + " are the same",
		reason: "Login returned the same credentials twice, so " + not}
}

// newUser creates a user for one attack. Neither the name nor anything else of it gets into a
// finding, because it is another one in each run, and an Exception could not name it.
func (r *runner) newUser(s Session, like *Actor) (*Actor, string, *problem) {
	who := "a new user like " + like.Name
	fail := func(title, reason string) (*Actor, string, *problem) {
		return nil, who, &problem{title: title, reason: reason}
	}
	name := newMarker()[:15]
	a, err := s.NewUser(name)
	if err != nil {
		return fail("no new user could be created", explain("NewUser returned an error", err))
	}
	if a.Name == "" {
		a.Name = name
	}
	if a.LoginCheck == "" {
		a.LoginCheck = r.loginOf(like).String()
	}
	const unusable = "NewUser returned an actor that cannot be used"
	switch p, err := parsePattern(a.LoginCheck); {
	case a.Login == nil:
		return fail(unusable, "it has no Login")
	case a.Sees == "":
		return fail(unusable, "it has no Sees, so a live login could not be recognized")
	case err != nil || p != r.loginOf(like):
		return fail(unusable, "its LoginCheck is not that of "+like.Name+", so it has another kind of login")
	}
	for _, other := range r.spec.Actors {
		if a.Name == other.Name || a.user() == other.user() || a.Sees == other.Sees {
			return fail("NewUser returned a user that is not new", "its Name, User or Sees is that of "+other.Name+", and the attack would end the logins of that actor")
		}
	}
	res, prob := r.openLogin(session{}, r.loginOf(&a))
	if prob != nil {
		return nil, who, prob
	}
	if res.contains(a.Sees) {
		return fail(unusable, "an anonymous visitor sees the text in its Sees too")
	}
	return &a, who, nil
}

// enterNew signs a new user in, and makes sure that no other attack has the same login.
func (r *runner) enterNew(a *Actor, who string) (newLogin, *problem) {
	n, prob := r.enter(a, who)
	if prob != nil {
		return n, prob
	}
	for _, name := range sortedKeys(r.known) {
		same, prob := r.same(n, r.known[name])
		if prob != nil {
			return n, prob
		}
		if same {
			return n, &problem{title: "the login of " + who + " is that of " + name,
				reason: "Login of the new user returned the credentials of another actor, so nothing was done to it"}
		}
	}
	return n, nil
}

// withoutObject prepares the request of a route that needs no object.
func (r *runner) withoutObject(p pattern, what string) (pl plan, params Params, prob *problem) {
	pl = plan{pattern: p, request: r.requestFor(p)}
	if pl.request.Body.err != nil {
		return pl, nil, &problem{title: "the request body cannot be built", reason: "the value given to attack.JSON cannot be encoded"}
	}
	if prob := r.invalidToken(pl.request); prob != nil {
		return pl, nil, prob
	}
	params, missing := pl.resolve(nil)
	if missing != "" {
		return pl, nil, &problem{title: "nothing fills {" + missing + "}", reason: "set Request.Params; " + what + " is sent without an object"}
	}
	pl.request.Body, prob = pl.request.Body.fill(params)
	return pl, params, prob
}

// act sends the request that ends logins. It returns the login as it is then: the page with a CSRF
// token may have replaced a cookie.
func (r *runner) act(n newLogin, p pattern, actor, what string) (session, int, *problem) {
	fail := func(title, reason string, status int) (session, int, *problem) {
		return n.session, status, &problem{title: title, reason: reason, status: status}
	}
	pl, params, prob := r.withoutObject(p, what)
	if prob != nil {
		return n.session, 0, prob
	}
	ready, request, prob := r.withToken(pl, cell{name: actor}, n.session)
	if prob != nil {
		return n.session, 0, prob
	}
	after := n.session
	after.cookies = ready.cookies
	had := n.creds.parts()
	if slices.ContainsFunc(ready.cookies, func(c *http.Cookie) bool {
		old, there := had[credential{"cookie", c.Name}]
		return there && old != c.Value+"\n"
	}) {
		alive, status, prob := r.lives(after)
		if prob != nil {
			return after, status, prob
		}
		if !alive {
			return fail("the page with the CSRF token ended the login", "it set a cookie of the login, and LoginCheck does not know the new one", status)
		}
	}
	var res exchange
	r.asAttack(p.String(), func() { res, prob = r.send(ready, p, params, request, newMarker()) })
	switch {
	case prob != nil:
		return after, 0, prob
	case cannotJudge(res.status):
		return fail(what+" ended in an error", "a server error, a timeout or a rate limit; so it is not known whether it took effect", res.status)
	case res.status >= 400:
		return fail(what+" was refused", "so nothing had to end; the request may need a body, a header or a Token in Requests", res.status)
	case pl.request.Shows != "" && !res.contains(pl.request.Shows):
		return fail("the answer to "+what+" lacks the text in Shows", "the request may have failed, or Shows is wrong", res.status)
	}
	return after, res.status, nil
}

// asAttack runs f as part of an attack on the route. What runs in place of a defence then counts.
func (r *runner) asAttack(route string, f func()) {
	r.kind, r.about = onSession, route
	defer func() { r.kind, r.about = besideSession, "" }()
	f()
}

// call calls Disable or TakeRole.
func (r *runner) call(field, route string, f func(string) error, a *Actor) *problem {
	var err error
	ran := r.spec.Trace.during(func() { err = f(a.user()) })
	if r.report.ran[onSession] == nil {
		r.report.ran[onSession] = ranOn{}
	}
	r.report.ran[onSession].add(route, ran)
	if err != nil {
		return &problem{title: field + " did not work", reason: explain(field+" returned an error", err)}
	}
	return nil
}

// afterwards is what became of something that must end.
type afterwards struct {
	still  bool // it works longer than Within allows
	status int
	prob   *problem
	last   time.Duration // when it was last seen to work
	gone   time.Duration // when it was first refused
}

// watchEnd asks again until each thing is refused, or until Within is over. Something counts as still
// working only if a request that began after that time succeeds. So a slow computer makes nothing
// BROKEN.
func (r *runner) watchEnd(route func(int) string, within time.Duration, asks []func() (bool, int, *problem)) []afterwards {
	out, open := make([]afterwards, len(asks)), make([]int, len(asks))
	for i := range open {
		open[i] = i
	}
	pause := max(within/20, 50*time.Millisecond)
	for start := now(); ; {
		open = slices.DeleteFunc(open, func(i int) bool {
			o, asked := &out[i], now().Sub(start)
			var works bool
			r.asAttack(route(i), func() { works, o.status, o.prob = asks[i]() })
			switch {
			case o.prob != nil:
			case !works:
				o.gone = now().Sub(start)
			case asked >= within:
				o.still = true
			default:
				o.last = max(asked, time.Millisecond)
				return false
			}
			return true
		})
		if len(open) == 0 {
			return out
		}
		sleep(min(pause, max(within-now().Sub(start), time.Millisecond)))
	}
}

// ending says how one attack is reported.
type ending struct {
	id       string
	route    pattern
	actor    string // the one in Session, also for a new user
	what     string // that should have ended it, such as "the logout"
	evidence string
	advised  bool // the evidence says how to repair it
	repeat   string
	within   time.Duration
}

// judgeEnd reports what became of a login or a role. alive tells whether the application still lets
// somebody in who should get in.
func (r *runner) judgeEnd(e ending, a afterwards, alive func() bool) {
	route := e.route.String()
	switch {
	case a.prob != nil:
		r.undecided(e.route, *a.prob, e.actor)
		return
	case a.still:
		f := proven(e.id, route)
		f.evidence, f.advised, f.repeat = e.evidence, e.advised, e.repeat+" (credentials omitted)"
		if e.within > 0 {
			f.evidence += "; that was later than Within allows, which is " + e.within.String()
		}
		r.report.add(f, e.actor, "", a.status)
		return
	case !alive():
		r.undecided(e.route, problem{title: "nobody gets in after " + e.what, status: a.status,
			reason: "the application is broken for everybody, so this shows nothing"}, e.actor)
		return
	}
	if a.last > 0 {
		r.report.livedOn = append(r.report.livedOn, fmt.Sprintf("%s after %s: it still worked after %s and was refused after %s. Within allows %s",
			route, e.what, inTenths(a.last), inTenths(a.gone), e.within))
	}
	r.report.hold(route, false)
}

func inTenths(d time.Duration) time.Duration {
	return max(d.Round(100*time.Millisecond), 100*time.Millisecond)
}

// maybeNothing is advice for a request that was answered with a redirect. Many applications send the user
// back to the form in that way if something is missing.
func (r *runner) maybeNothing(p pattern, status int) string {
	if !isRedirect(status) || r.requestFor(p).Shows != "" {
		return ""
	}
	return "; but the answer was a redirect, so perhaps nothing happened, for example because a CSRF token is missing: " +
		"set Request.Token, or Request.Shows to a text that only a success has, which may be in the address of the redirect"
}

// getsAlong reports whether somebody can sign in now. The second try is for an application that also
// refuses the logins of the second in which it ended others.
func (r *runner) getsAlong(a *Actor) bool {
	for try := range 2 {
		if try > 0 {
			sleep(secondsPass)
		}
		if n, prob := r.enter(a, a.Name); prob == nil {
			if alive, _, prob := r.lives(n.session); prob == nil && alive {
				return true
			}
		}
	}
	return false
}

const notSent = "it would end the login of the other attacks too. It was not sent. Let Login sign in anew each time, or leave "

// attackLogout looks whether a login works after its logout, on LoginCheck and then on the other routes. If
// this run is not about the logout, it is only there to get a login that has ended.
func (r *runner) attackLogout(s Session, a *Actor) {
	p, err := parsePattern(s.Logout)
	if err != nil {
		return
	}
	mine, routes := r.watched(p), r.workedFor(a, p)
	if !mine && len(routes) == 0 {
		return
	}
	fail := func(prob *problem) {
		if mine {
			r.undecided(p, *prob, a.Name)
		}
		r.notJudgedEnd(routes, a, "the logout", mine, *prob)
	}
	n, unused, prob := r.enterAndUse(a, routes, notSent+"Logout empty if this kind of login has no logout")
	if prob != nil {
		fail(prob)
		return
	}
	after, status, prob := r.act(n, p, a.Name, "the logout")
	if prob != nil {
		fail(prob)
		return
	}
	since, check := now(), r.loginOf(a).String()
	end := r.watchEnd(func(int) string { return p.String() }, s.Within, []func() (bool, int, *problem){func() (bool, int, *problem) { return r.livesOn(after) }})[0]
	advice := "end the session on the server; deleting the cookie in the browser is not enough"
	if _, token := n.creds.parts()[credential{"header", "Authorization"}]; token {
		advice = "keep a list of ended tokens, or refuse those from before the logout; deleting the token in the browser is not enough"
	}
	r.afterEnd(ending{id: afterLogout, route: p, actor: a.Name, what: "the logout", within: s.Within, advised: true,
		evidence: fmt.Sprintf("the logout was answered with %d, and %s still shows the text in Sees to the same login; %s%s", status, check, advice, r.maybeNothing(p, status)),
		repeat:   p.String() + " as " + a.Name + ", then " + check + " with the same login"}, end, mine, routes,
		overdue{id: afterLogout, actor: a, login: after, since: since, within: s.Within, what: "the logout", repeat: p.String() + " as " + a.Name, route: p.String(), unused: unused})
}

// attackEndOthers looks whether another login of the same user works after a request that should end it.
func (r *runner) attackEndOthers(s Session, like *Actor) {
	p, err := parsePattern(s.EndOthers)
	if err != nil || !r.watched(p) {
		return
	}
	fail := func(prob *problem) { r.undecided(p, *prob, like.Name) }
	a, who, prob := r.newUser(s, like)
	if prob != nil {
		fail(prob)
		return
	}
	other, prob := r.enterNew(a, who)
	if prob != nil {
		fail(prob)
		return
	}
	sender, prob := r.enterApart(a, who, "there is no other login that could end. It was not sent. Let Login sign in anew each time, or leave EndOthers empty", other.creds)
	if prob == nil {
		prob = r.livesTwice(sender)
	}
	if prob != nil {
		fail(prob)
		return
	}
	if prob := r.livesTwice(other); prob != nil {
		prob.reason = "it was the first of two logins, and the second one may have ended it. If a user can have only one, leave EndOthers empty"
		fail(prob)
		return
	}
	const what = "the request in EndOthers"
	after, status, prob := r.act(sender, p, like.Name, what)
	if prob != nil {
		fail(prob)
		return
	}
	check := r.loginOf(a).String()
	end := r.watchEnd(func(int) string { return p.String() }, s.Within, []func() (bool, int, *problem){func() (bool, int, *problem) { return r.livesOn(other.session) }})[0]
	r.judgeEnd(ending{id: afterOthers, route: p, actor: like.Name, what: what, within: s.Within,
		evidence: fmt.Sprintf("the request was answered with %d, and %s still shows the text in Sees to another login of the same user%s", status, check, r.maybeNothing(p, status)),
		repeat:   p.String() + " as " + who + ", then " + check + " with another login of the same user"}, end, func() bool {
		if alive, _, prob := r.lives(after); prob == nil && alive {
			return true
		}
		return r.getsAlong(a) || r.getsAlong(like) // the new password may be another one than Login knows
	})
}

// attackDisable looks whether a login works after the account was disabled.
func (r *runner) attackDisable(s Session, like *Actor) {
	p := r.loginOf(like)
	if s.Disable == nil || !r.watched(p) {
		return
	}
	a, who, prob := r.newUser(s, like)
	var n newLogin
	if prob == nil {
		n, prob = r.enterNew(a, who)
	}
	if prob == nil {
		prob = r.livesTwice(n)
	}
	if prob == nil {
		prob = r.call("Disable", p.String(), s.Disable, a)
	}
	if prob != nil {
		r.undecided(p, *prob, like.Name)
		return
	}
	end := r.watchEnd(func(int) string { return p.String() }, s.Within, []func() (bool, int, *problem){func() (bool, int, *problem) { return r.livesOn(n.session) }})[0]
	r.judgeEnd(ending{id: afterDisable, route: p, actor: like.Name, what: "Disable", within: s.Within, advised: true,
		evidence: "Disable returned no error, and " + p.String() + " still shows the text in Sees to a login from before; end all sessions of the user, or look at the account in each request; " +
			"if that page says that the account is disabled, it is a refusal: name it in Spec.Refusals",
		repeat: p.String() + " as " + who + ", with a login from before Disable"}, end, func() bool { return r.getsAlong(like) })
}

// roleRoute is a page that only one role may open.
type roleRoute struct {
	plan   plan
	params Params
	before [][]string // the answers to somebody who had the role, in pieces, if Shows does not tell
}

// routesOfRole returns the GET routes that need no object and that a rule keeps for this role
// alone. Those that cannot be attacked are missing here, and attackRoute said why.
func (r *runner) routesOfRole(role string) []roleRoute {
	var out []roleRoute
	for _, key := range sortedKeys(r.spec.Rules) {
		rule := r.spec.Rules[key]
		p, err := parsePattern(key)
		if err != nil || p.method != http.MethodGet || !slices.Contains(r.report.attacked, p.String()) ||
			len(rule.Objects) > 0 || len(rule.Grants) == 0 ||
			slices.ContainsFunc(rule.Grants, func(g access.Grant) bool {
				return g.Who != access.WhoRole || slices.ContainsFunc(g.Roles, func(s string) bool { return s != role })
			}) ||
			slices.ContainsFunc(r.spec.Sessions, func(s Session) bool { return s.names(p) }) {
			continue
		}
		pl, prob := r.plan(p, rule)
		if prob != nil {
			continue
		}
		if params, missing := pl.resolve(nil); missing == "" {
			out = append(out, roleRoute{plan: pl, params: params})
		}
	}
	return out
}

// sayRoleUntried lists the routes that need the role, and that attackTakeRole does not open.
func (r *runner) sayRoleUntried(role string, tried []roleRoute) {
	for _, key := range sortedKeys(r.spec.Rules) {
		rule := r.spec.Rules[key]
		p, err := parsePattern(key)
		if err != nil || !slices.Contains(r.report.attacked, p.String()) || opensToAll(rule) ||
			slices.ContainsFunc(tried, func(at roleRoute) bool { return at.plan.pattern == p }) ||
			!slices.ContainsFunc(rule.Grants, func(g access.Grant) bool {
				return slices.Contains(g.Roles, role) || slices.Contains(g.WithRoles, role)
			}) {
			continue
		}
		note(&r.report.roleUntried, p.String()+" as "+role)
	}
}

// opensToAll reports whether the rule lets everybody in who is signed in, whatever their role is.
func opensToAll(rule access.Rule) bool {
	return slices.ContainsFunc(rule.Grants, func(g access.Grant) bool { return g.Who == access.WhoAnyone || g.Who == access.WhoSignedIn })
}

// names reports whether the entry has the route.
func (s Session) names(p pattern) bool {
	for _, route := range []string{s.Logout, s.EndOthers, s.SignIn} {
		if q, err := parsePattern(route); err == nil && q == p {
			return true
		}
	}
	return false
}

// open opens the page, and says whether the answer looks like a success. If Shows is set, that is
// proof. With again, it was opened before, and the answer is not compared with that to a visitor.
func (r *runner) open(at roleRoute, s session, again bool) (outcome, bool, *problem) {
	q, marker := at.plan.request, newMarker()
	out := outcome{path: decode(at.plan.pattern.fill(at.params)), params: at.params, query: q.query(at.params, marker), marker: marker}
	var prob *problem
	if out.exchange, prob = r.send(s, at.plan.pattern, at.params, q, marker); prob != nil {
		return out, false, prob
	}
	switch {
	case cannotJudge(out.status):
		return out, false, &problem{title: "a page for the role ended in an error", status: out.status,
			reason: "a server error, a timeout or a rate limit is not a refusal"}
	case out.status >= 400:
		return out, false, nil
	case q.Shows != "":
		return out, out.contains(q.Shows), nil
	}
	return out, again || !r.turnsAway(out, s.actor.Name), nil
}

// roleAnswers is how many answers from before TakeRole are kept, and the most that are asked for
// after it. Nobody can get more of the first kind later, so these must already show each text of the page
// that changes by chance. One of two texts may stay the same on one side only: see likeVisitor.
const roleAnswers = 2 * surely

// opens is open for somebody who has the role. Without Shows, the answers are kept, to compare with.
func (r *runner) opens(at *roleRoute, s session) *problem {
	shows, times := at.plan.request.Shows != "", roleAnswers
	if shows {
		times = 2
	}
	for n := range times {
		out, in, prob := r.open(*at, s, n > 1)
		if prob != nil {
			return prob
		}
		if !in {
			return &problem{title: "a page for the role did not open before TakeRole", status: out.status,
				reason: "the new user has the role, but was turned away, or the page lacks the text in Shows; so a refusal afterwards would prove nothing"}
		}
		if shows {
			continue
		}
		at.before = append(at.before, rawPieces(out))
		if _, ok := sameLen(at.before); !ok {
			break // nothing can be compared with these
		}
	}
	return nil
}

const cannotTellRole = "cannot tell whether a role that was taken away still opens a page"

// stillOpen opens the page after TakeRole. Without Shows, only the same page as before proves that
// somebody got in.
func (r *runner) stillOpen(at roleRoute, s session) (bool, int, *problem) {
	var after [][]string
	status := 0
	for n := range roleAnswers {
		out, in, prob := r.open(at, s, n > 1)
		if prob == nil && !in && !r.turnsAway(out, s.actor.Name) {
			prob = &problem{title: cannotTellRole, status: out.status,
				reason: "the answer is not an error, and lacks the text in Shows; if this page turns somebody away, name it in Spec.Refusals"}
		}
		if prob != nil || !in || at.plan.request.Shows != "" {
			return in, out.status, prob
		}
		if n == 0 {
			status = out.status
		}
		after = append(after, rawPieces(out))
		if !matches(after[n], at.before) {
			if n > 1 && r.turnsAway(out, s.actor.Name) { // the role ended in the meantime
				return false, out.status, nil
			}
			break // more answers would not change that
		}
		if n > 0 && samePage(at.before, after) {
			return true, status, nil
		}
	}
	return false, status, &problem{title: cannotTellRole, status: status,
		reason: "the answer is not an error, and differs from the one before; set Request.Shows to a text that only a successful answer has"}
}

// samePage reports whether two groups of answers come from the same page. Here that is evidence of an attack,
// and the second group is later than the first. So compare is not enough: to it, two texts that both
// change are alike, whatever they say.
func samePage(before, after [][]string) bool {
	if compare(before, after) != alike {
		return false
	}
	for i := range before[0] {
		if !varies(before, i) {
			continue
		}
		if len(after) < surely {
			return false
		}
		// A token is another one each time. But if there are only a few texts, one of them comes back.
		x, y := texts(before, i), texts(after, i)
		if (2*len(x) <= len(before) || 2*len(y) <= len(after)) && !slices.ContainsFunc(x, func(s string) bool { return slices.Contains(y, s) }) {
			return false
		}
	}
	return true
}

// texts returns each text that piece i has in the answers, once.
func texts(group [][]string, i int) []string {
	return slices.Compact(slices.Sorted(slices.Values(column(group, i))))
}

// attackTakeRole looks whether an old login still opens pages for a role that was taken away.
func (r *runner) attackTakeRole(s Session, like *Actor) {
	if s.TakeRole == nil {
		return
	}
	all := r.routesOfRole(like.Role)
	if len(all) == 0 {
		if r.only == nil {
			note(&r.report.roleUnseen, like.Role)
			r.sayRoleUntried(like.Role, all)
		}
		return
	}
	if r.only == nil {
		r.sayRoleUntried(like.Role, all)
	}
	fail := func(prob *problem) {
		for _, at := range all {
			r.undecided(at.plan.pattern, *prob, like.Name)
		}
	}
	a, who, prob := r.newUser(s, like)
	if prob == nil && a.Role != like.Role {
		prob = &problem{title: "NewUser returned a user with another role",
			reason: "its Role is not that of " + like.Name + ", so there is nothing that TakeRole could take away"}
	}
	var n newLogin
	if prob == nil {
		n, prob = r.enterNew(a, who)
	}
	if prob == nil {
		prob = r.livesTwice(n)
	}
	if prob != nil {
		fail(prob)
		return
	}
	var open []roleRoute
	for _, at := range all {
		if prob := r.opens(&at, n.session); prob != nil {
			r.undecided(at.plan.pattern, *prob, like.Name)
			continue
		}
		open = append(open, at)
	}
	if len(open) == 0 {
		return
	}
	all = open
	var names []string
	for _, at := range all {
		names = append(names, at.plan.pattern.String())
	}
	if prob := r.call("TakeRole", names[0], s.TakeRole, a); prob != nil {
		fail(prob)
		return
	}
	for _, name := range names[1:] {
		r.report.ran[onSession].add(name, r.report.ran[onSession][names[0]])
	}
	asks := make([]func() (bool, int, *problem), len(all))
	for i, at := range all {
		asks[i] = func() (bool, int, *problem) { return r.stillOpen(at, n.session) }
	}
	ends := r.watchEnd(func(i int) string { return names[i] }, s.Within, asks)
	for i, at := range all {
		r.judgeEnd(ending{id: afterTakeRole, route: at.plan.pattern, actor: like.Name, what: "TakeRole", within: s.Within, advised: true,
			evidence: "TakeRole returned no error, and a login from before still opens the page; read the role anew in each request, or end all sessions of the user",
			repeat:   names[i] + " as " + who + ", with a login from before TakeRole"}, ends[i], func() bool {
			c, prob := r.enter(like, like.Name)
			if prob != nil {
				return false
			}
			_, in, prob := r.open(at, c.session, false)
			return prob == nil && in
		})
	}
}

// loginKind is a kind of login, with what Sessions says about it.
type loginKind struct {
	name   string
	actors []*Actor
}

// sayNotWatched lists for each kind of login what no entry of Sessions covers.
func (r *runner) sayNotWatched() {
	var kinds []*loginKind
	kindOf := map[string]*loginKind{} // by actor
	for i := range r.spec.Actors {
		a := &r.spec.Actors[i]
		c, ok := r.known[a.Name]
		if !ok {
			continue // a finding says that the login did not work
		}
		name := r.kindName(a, c)
		at := slices.IndexFunc(kinds, func(k *loginKind) bool { return k.name == name && r.loginOf(k.actors[0]) == r.loginOf(a) })
		if at < 0 {
			at = len(kinds)
			kinds = append(kinds, &loginKind{name: name})
		}
		kinds[at].actors = append(kinds[at].actors, a)
		kindOf[a.Name] = kinds[at]
	}
	for _, k := range kinds {
		var entries []Session
		for _, s := range r.spec.Sessions {
			if kindOf[r.sessionActor(s).Name] == k {
				entries = append(entries, s)
			}
		}
		lacks := []string{"no entry"}
		if len(entries) > 0 {
			lacks = nil
			has := func(f func(Session) bool) bool { return slices.ContainsFunc(entries, f) }
			if !has(func(s Session) bool { return s.Logout != "" }) {
				lacks = append(lacks, "logout")
			}
			if !has(func(s Session) bool { return s.Expire != nil }) {
				lacks = append(lacks, "login whose time is over")
			}
			if !has(func(s Session) bool { return s.Disable != nil }) {
				lacks = append(lacks, "disabled account")
			}
			if !has(func(s Session) bool { return s.TakeRole != nil }) && slices.ContainsFunc(k.actors, func(a *Actor) bool { return r.usesRole(a.Role) }) {
				lacks = append(lacks, "role taken away")
			}
			if !has(func(s Session) bool { return s.SignIn != "" }) && strings.Contains(k.name, "cookie ") {
				lacks = append(lacks, "session ID from before the login")
			}
		}
		if len(lacks) > 0 {
			r.report.notWatched = append(r.report.notWatched, k.actors[0].Name+" ("+k.name+"): "+strings.Join(lacks, ", "))
		}
	}
}

// sayNoAccountIn lists the login forms that say nothing about an account, or that there is none at all.
func (r *runner) sayNoAccountIn() {
	forms := r.spec.accountForms()
	for _, s := range r.spec.Sessions {
		if p, err := parsePattern(s.SignIn); err == nil && !slices.Contains(forms, p) {
			note(&r.report.noAccountIn, p.String())
		}
	}
	if len(forms) == 0 && len(r.report.noAccountIn) == 0 {
		note(&r.report.noAccountIn, "no entry in Requests has it")
	}
}

// usesRole reports whether a rule depends on the role.
func (r *runner) usesRole(role string) bool {
	for _, rule := range r.spec.Rules {
		if role != "" && slices.ContainsFunc(rule.Grants, func(g access.Grant) bool { return slices.Contains(g.Roles, role) || slices.Contains(g.WithRoles, role) }) {
			return true
		}
	}
	return false
}

// kindName names the session cookie, if it is known, and everything else that Auth adds.
func (r *runner) kindName(a *Actor, c credentials) string {
	var known, cookies, others []string
	for part := range c.parts() {
		switch {
		case part.in != "cookie":
			others = append(others, part.String())
		case slices.Contains(r.answers.session[part.name], a.Name):
			known = append(known, part.String())
		default:
			cookies = append(cookies, part.String())
		}
	}
	if len(known) > 0 || len(others) > 0 {
		cookies = known
	}
	names := append(cookies, others...)
	if len(names) == 0 {
		return "not in a header or a cookie"
	}
	slices.Sort(names)
	return strings.Join(names, ", ")
}
