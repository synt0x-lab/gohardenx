package attack

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
)

// Run attacks the application and fails the test unless every attack ran and
// none succeeded. In GitHub Actions, the summary page of the run shows a failure too, also one of
// Prove and ProveRoutes.
func Run(t testing.TB, spec Spec) {
	t.Helper()
	onlyInTests()
	file := openSarif(t)
	r := checkWithFiles(spec, t.Name())
	saved := file.save(t, r, spec.Trace)
	if r.green() {
		t.Log("\n" + r.String() + saved)
		return
	}
	t.Errorf("\n%s\n%sRun again: go test -run '^%s$'", r, saved, t.Name())
	summarize(t, t.Name(), r, r.brief()...)
}

func checkWithFiles(spec Spec, test string) *report {
	r := check(spec)
	r.files(spec, test)
	r.needSnapshot(spec)
	return r
}

func onlyInTests() {
	if !testing.Testing() {
		panic("attack: only available in a test binary")
	}
}

type runner struct {
	spec    Spec
	report  *report
	logins  []*login // every LoginCheck in use
	users   []string // in the order of the actors
	alive   map[loginUse]session
	answers answers
	listed  map[string]bool // lists that were checked

	compared map[string]pattern // kinds that are compared with a missing one, and a route

	only    map[string]bool        // the patterns of the rules to test; nil means all
	kind    attackKind             // of the request that is being sent
	asked   string                 // the route that an OPTIONS request is about
	last    map[string]session     // the last login of each actor
	reuse   bool                   // that one will do
	wrote   []string               // the routes that were asked to write, in order
	aliveAt map[string]int         // how many there were when an actor was last seen to be signed in
	ended   map[string]string      // what sinceAlive said about an actor
	nowhere string                 // a segment of a path that no route has
	later   []func()               // attacks after which a user may keep more rights
	about   string                 // the route that a request of an attack on logins belongs to
	known   map[string]credentials // of a login of each actor, for the attacks on logins

	links map[pattern]access.Rule // the rules with Link
	codes map[string][]string     // every code that New returned, by kind
	once  map[string]bool         // kinds whose Read shows an object only once

	visits   []refusedVisit // for attackInvented
	worked   []worked       // for the logins that are over
	invented []invented

	secrets secrets     // for attackLog
	log     *watchedLog // nil if this run does not look at it

	refusals map[string][][]Refusal // more pages of Spec.Refusals for each actor, see onlyByChance
}

// problem says why an attack could not be judged.
type problem struct {
	title  string
	reason string
	global bool // not specific to the route
	status int
}

func check(spec Spec) *report { return checkOnly(spec, nil, false) }

// checkOnly attacks only the routes with these rules, or all if only is nil. The rules stay
// whole, because an attack may need those of other routes. Whether every route has a rule is
// then no question. With slow, a very large body took too long before, and none is sent.
func checkOnly(spec Spec, only map[string]bool, slow bool) *report {
	r := &runner{alive: map[loginUse]session{}, only: only, nowhere: "none-" + newMarker()[3:15], last: map[string]session{}, aliveAt: map[string]int{}, ended: map[string]string{},
		report:  &report{good: map[string][]seenAnswer{}, heldOn: map[string]int{}, ran: map[attackKind]ranOn{}, ranAny: ranOn{}, notTried: spec.notTried(), access: map[string][]userAccess{}, slowBody: slow},
		answers: answers{checks: map[string]*tally{}}, listed: map[string]bool{}, compared: map[string]pattern{}, refusals: map[string][][]Refusal{}}
	r.report.limits = limitsOf(spec.Target.server)
	spec.useHosts()
	r.spec = spec.caught(func(err error) {
		r.report.add(finding{verdict: inconclusive, title: "Refusals did not return", evidence: explain("Refusals returned an error", err)}, "", "", 0)
	})
	r.findLinks()
	if !r.validate() {
		return r.report
	}
	r.openLog()
	if !r.checkAnonymous() {
		return r.report
	}
	r.readLog()
	r.dropLeftRules()
	r.coverage()
	if only == nil {
		for _, kind := range sortedKeys(r.compared) { // last, because it is no attack and creates an object
			clear(r.alive)
			r.checkMissing(r.compared[kind], kind)
		}
	}
	r.findSessionCookies()
	r.attackRaces()
	for _, attack := range r.later {
		attack()
	}
	r.judgeAnswers()
	r.sayWhoSends()
	r.attackSessions()
	r.judgeCookies()
	if only == nil {
		r.attackSlowly()
	}
	r.attackInvented()
	if only == nil {
		r.explainLeftRules()
		r.compareRoutes()
	}
	r.attackLog()
	r.report.accept(slices.DeleteFunc(slices.Clone(spec.Exceptions), func(e Exception) bool { return only != nil && !only[e.route()] }))
	return r.report
}

func (r *runner) misconfigured(title, reason string) {
	r.report.add(finding{verdict: inconclusive, title: title, evidence: reason}, "", "", 0)
}

func (r *runner) validate() bool {
	s := r.spec
	var names []string
	bad := func(title, reason string) { r.misconfigured("the spec is incomplete: "+title, reason) }
	if s.Target.wrong != "" {
		bad("bad Target", s.Target.wrong)
	} else if s.Target.do == nil {
		bad("no Target", "there is nothing to attack")
	}
	if title, reason := s.wrongHosts(); title != "" && s.Target.wrong == "" {
		bad(title, reason)
	}
	if len(s.Routes) == 0 {
		bad("no Routes", "without the list of routes, nothing can be covered")
	}
	if len(s.Actors) == 0 {
		bad("no Actors", "without a signed-in actor, a refusal proves nothing")
	}
	const form = "it must be a method and a path without placeholders, such as \"GET /account\""
	needed := slices.ContainsFunc(s.Actors, func(a Actor) bool { return a.LoginCheck == "" })
	if (needed || s.LoginCheck != "") && r.addLogin(s.LoginCheck) != nil {
		bad("no usable LoginCheck", form)
	}
	sees := map[string]string{} // text to user
	for _, a := range s.Actors {
		if a.LoginCheck != "" && r.addLogin(a.LoginCheck) != nil {
			bad("actor "+a.Name+" has no usable LoginCheck", form)
		}
		switch {
		case a.Name == "" || a.Name == Anonymous || a.Name == InvalidSession || slices.Contains(names, a.Name):
			bad("bad actor name", "every actor needs a unique name other than "+Anonymous+" and "+InvalidSession)
		case a.User == Anonymous || a.User == InvalidSession:
			bad("actor "+a.Name+" has a bad User", a.User+" is a visitor without a login")
		case a.Login == nil:
			bad("actor "+a.Name+" has no Login", "the actor cannot sign in")
		case a.Sees == "" || sees[a.Sees] != "" && sees[a.Sees] != a.user():
			bad("actor "+a.Name+" has no unique Sees", "a live login of this user could not be recognized")
		}
		names = append(names, a.Name)
		note(&r.users, a.user())
		sees[a.Sees] = a.user()
	}
	groups := r.validGroups(bad)
	for _, name := range sortedKeys(s.Objects) {
		o := s.Objects[name]
		if o.New == nil {
			bad("object "+name+" has no New", "no fresh object can be created")
		}
		if o.Read != "" {
			if p, err := parsePattern(o.Read); err != nil || p.method == "" {
				bad("object "+name+" has a bad Read", "it must be a method and a path")
			}
		}
		if o.ReadAs != "" && !slices.Contains(names, o.ReadAs) {
			bad("object "+name+" names an unknown actor", "ReadAs must be the Name of an actor")
		}
		for _, n := range o.Owners {
			if !slices.Contains(r.users, n) && !slices.Contains(groups, n) {
				bad("object "+name+" names an unknown user", "Owners must be the User of an actor, which is the Name if User is empty, or one of its Groups")
			}
		}
	}
	seen := map[string]bool{}
	for _, c := range s.NotChecked {
		key := checkKey(c.Check)
		switch {
		case key == "":
			bad("NotChecked has an unknown Check", "use Headers, Cookies, NoStore, SlowClients, GroupMembers, or the name of a header that is checked")
		case oneLine(c.Reason) == "":
			bad("NotChecked has no reason for "+key, "say why the check is not needed here")
		case seen[key]:
			bad("NotChecked has "+key+" twice", "one entry and one reason are enough")
		}
		seen[key] = true
	}
	for i, e := range s.Exceptions {
		if why := e.invalid(); why != "" {
			bad(fmt.Sprintf("bad exception number %d", i+1), why)
		}
	}
	for i := range s.Sessions {
		if why := r.invalidSession(i); why != "" {
			bad(fmt.Sprintf("bad Sessions number %d", i+1), why)
		}
	}
	for i := range s.Races {
		if why := r.invalidRace(i); why != "" {
			bad(fmt.Sprintf("bad Races number %d", i+1), why)
		}
	}
	for _, key := range sortedKeys(s.Requests) {
		if why := r.invalidAccount(key); why != "" {
			bad("Requests of "+key+" cannot be used", why)
		}
	}
	for i, l := range s.LeftOut {
		if why := l.invalid(); why != "" {
			bad(fmt.Sprintf("bad LeftOut number %d", i+1), why)
		}
	}
	return len(r.report.findings) == 0
}

// login is a LoginCheck with what an anonymous visitor gets there.
type login struct {
	pattern pattern
	refusal []outcome
	more    []outcome // taken later, see onlyByChance
}

// addLogin remembers each LoginCheck once.
func (r *runner) addLogin(s string) error {
	p, err := parsePattern(s)
	if err == nil && (p.method == "" || len(p.placeholders()) > 0) {
		err = errors.New("not usable")
	}
	if err == nil && !slices.ContainsFunc(r.logins, func(l *login) bool { return l.pattern == p }) {
		r.logins = append(r.logins, &login{pattern: p})
	}
	return err
}

func (r *runner) loginOf(a *Actor) pattern {
	s := a.LoginCheck
	if s == "" {
		s = r.spec.LoginCheck
	}
	p, _ := parsePattern(s)
	return p
}

// openLogin requests a LoginCheck.
func (r *runner) openLogin(s session, p pattern) (exchange, *problem) {
	req := r.requestFor(p).withoutBody()
	return r.send(s, p, req.Params, req, "")
}

// checkAnonymous makes sure that every LoginCheck can tell a login from none,
// and remembers what a refusal looks like there.
func (r *runner) checkAnonymous() bool {
	for _, l := range r.logins {
		for range 2 {
			res, prob := r.openLogin(session{}, l.pattern)
			if prob == nil && res.status >= 500 {
				prob = &problem{title: "LoginCheck does not work", reason: "the application answered an anonymous visitor with a server error"}
			}
			for _, a := range r.spec.Actors {
				if prob == nil && r.loginOf(&a) == l.pattern && res.contains(a.Sees) {
					prob = &problem{title: "LoginCheck does not work", reason: "an anonymous visitor sees the same text as " + a.Name}
				}
			}
			if prob != nil {
				if prob.title != guardRefusesHost { // which is not about this route
					prob.reason = l.pattern.String() + ": " + prob.reason
				}
				r.misconfigured(prob.title, prob.reason)
				return false
			}
			l.refusal = append(l.refusal, outcome{exchange: res, path: l.pattern.path})
		}
	}
	return true
}

var commonMethods = []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete}

// registered returns the routes as reports write them.
func (s Spec) registered() map[string]bool {
	out := map[string]bool{}
	for _, name := range s.Routes {
		if p, err := parsePattern(name); err == nil {
			out[p.String()] = true
		}
	}
	return out
}

// coverage pairs routes with rules and attacks each pair.
func (r *runner) coverage() {
	used := map[string]bool{}
	registered := r.spec.registered()
	rules := map[string]access.Rule{} // by normalized pattern
	for _, key := range sortedKeys(r.spec.Rules) {
		p, err := parsePattern(key)
		if err != nil || p.method == "" {
			r.report.add(finding{verdict: inconclusive, coverage: true, route: key, title: "the rule names no method",
				evidence: "write one rule per method, such as \"GET /export\""}, "", "", 0)
			continue
		}
		if _, twice := rules[p.String()]; twice {
			r.twice("Rules", p)
		}
		rules[p.String()] = r.spec.Rules[key]
	}
	if r.only != nil {
		for _, key := range sortedKeys(rules) {
			if p, _ := parsePattern(key); r.only[key] && (registered[key] || registered[p.withMethod("").String()]) {
				r.attackRoute(p, rules[key])
			}
		}
		return
	}
	left := r.leaveOut(registered, rules)
	r.report.routes = len(registered)
	if len(left) > 0 && len(left) == len(registered) {
		r.misconfigured("every route is left out", "nothing was attacked")
	}
	r.unusedObjects(rules)
	asked := map[string]bool{}
	for _, key := range sortedKeys(r.spec.Requests) {
		if p, err := parsePattern(key); err == nil {
			if asked[p.String()] {
				r.twice("Requests", p)
			}
			asked[p.String()] = true
		}
	}
	var routes, uncovered []string // lines to copy into Rules
	noRule := func(p pattern) {
		line := fmt.Sprintf("%q: access.Rule{},", p)
		if p.method == "" {
			line = fmt.Sprintf("// %q serves every method: write one entry for each, such as %q", p, p.withMethod(http.MethodGet))
		}
		routes, uncovered = append(routes, p.String()), append(uncovered, line)
	}
	for _, name := range sortedKeys(registered) {
		p, _ := parsePattern(name)
		if left[name] {
			continue
		}
		if p.method != "" {
			rule, ok := rules[name]
			used[name] = ok
			if !ok || len(rule.Grants) == 0 {
				noRule(p)
				continue
			}
			r.attackRoute(p, rule)
			continue
		}
		// The pattern serves every method. Rules cover some of them; the
		// handler must refuse the others.
		var covered []pattern
		for _, key := range sortedKeys(rules) {
			q, _ := parsePattern(key)
			if q.withMethod("").String() == name && !registered[key] {
				used[key] = true
				covered = append(covered, q)
			}
		}
		if len(covered) == 0 {
			noRule(p)
			continue
		}
		for _, q := range covered {
			if rule := rules[q.String()]; len(rule.Grants) == 0 {
				noRule(q)
			} else {
				r.attackRoute(q, rule)
			}
		}
		for _, m := range commonMethods {
			q := p.withMethod(m)
			if _, ok := rules[q.String()]; !ok && !registered[q.String()] {
				like := covered[0]
				for _, c := range covered { // whoever may use one method says more than who may use none
					if nobody, _ := forNobody(rules[c.String()]); !nobody {
						like = c
						break
					}
				}
				r.attackMethod(q, like, rules[like.String()])
			}
		}
	}
	if len(uncovered) > 0 {
		r.report.add(noRules(routes, uncovered), "", "", 0)
	}
	for _, key := range sortedKeys(rules) {
		if !used[key] {
			r.report.add(finding{verdict: inconclusive, coverage: true, route: key, title: "the rule has no route",
				evidence: "Routes does not list it, so the rule was never tested"}, "", "", 0)
		}
	}
	pages := r.pages()
	for _, key := range sortedKeys(r.spec.Requests) {
		p, err := parsePattern(key)
		if err == nil && used[p.String()] {
			continue
		}
		reason := "no route with a rule has this pattern"
		if err == nil && (left[p.String()] || left[p.withMethod("").String()]) {
			if pages[p.String()] {
				continue // still opened for the attacks on other routes
			}
			reason = "LeftOut leaves this route out, and nothing else opens it; remove the entry"
		}
		r.report.add(finding{verdict: inconclusive, coverage: true, route: key, title: "the entry in Requests was not used",
			evidence: reason}, "", "", 0)
	}
	for _, s := range r.spec.Routes {
		if _, err := parsePattern(s); err != nil {
			r.report.add(finding{verdict: inconclusive, coverage: true, title: "Routes has an invalid pattern",
				evidence: "a pattern needs a path that starts with a slash"}, "", "", 0)
		}
	}
}

// noRules is one finding for all routes without a rule, with a line to copy for each.
func noRules(routes, list []string) finding {
	f := proven(routeNoRule, "")
	f.title = fmt.Sprintf("%d routes have no rule that says who may use them", len(routes))
	if len(routes) == 1 {
		f.title = "1 route has no rule that says who may use it"
	}
	f.coverage, f.noRule, f.list = true, routes, list
	f.advised, f.evidence = true, "Rules has no entry for them, or one that grants nothing; copy the lines and replace access.Rule{}"
	return f
}

// twice reports two keys that differ only in the space after the method.
func (r *runner) twice(field string, p pattern) {
	r.report.add(finding{verdict: inconclusive, coverage: true, route: p.String(), title: field + " has this pattern twice",
		evidence: "the keys differ only in their spaces, and only one entry would count"}, "", "", 0)
}

// unusedObjects reports kinds that nothing uses. One with a Read is still looked for in
// lists.
func (r *runner) unusedObjects(rules map[string]access.Rule) {
	used := map[string]bool{}
	for _, rule := range rules {
		for _, kind := range rule.Objects {
			used[kind] = true
		}
		for _, ref := range rule.Params {
			used[ref.Object] = true
		}
	}
	for _, kind := range sortedKeys(r.spec.Objects) {
		if !used[kind] && r.spec.Objects[kind].Read == "" {
			r.report.add(finding{verdict: inconclusive, coverage: true, title: "the object " + kind + " is not used",
				evidence: "no rule names it, and it has no Read, so it is not looked for in lists either"}, "", "", 0)
		}
	}
}

// attackMethod sends a method that no rule names to a route that serves every
// method, as an actor who may use the route with the method in like.
func (r *runner) attackMethod(p, like pattern, rule access.Rule) {
	pl, prob := r.plan(like, rule)
	if prob != nil {
		return // reported by attackRoute
	}
	clear(r.alive)
	for _, c := range pl.cells {
		if !c.allowed && !pl.nobody {
			continue
		}
		pl.pattern, pl.request.Body = p, Body{}
		pl.primary = "" // nothing to read back
		res := r.attempt(pl, c)
		switch {
		case res.problem != nil:
			r.undecided(p, *res.problem, c.name)
		case res.status < 400:
			f := proven(methodNoRule, p.String())
			f.coverage = true
			f.advised, f.evidence = true, "the pattern is registered without a method, and the handler accepts this one; register it with a method"
			if p.fallback {
				f.evidence = "what no other route serves accepts this method too; refuse it there, or write a rule for it"
			}
			f.repeat = fmt.Sprintf("%s as %s", p, c.name)
			r.report.add(f, c.name, "", res.status)
		case slices.Contains([]int{401, 403, 404, 405}, res.status):
			r.report.hold(p.String(), true)
		default:
			r.undecided(p, problem{title: "cannot tell whether the handler accepts this method",
				reason: "the pattern is registered without a method; register it with one", status: res.status}, c.name)
		}
		return
	}
}

func (r *runner) undecided(p pattern, prob problem, actor string) {
	f := finding{verdict: inconclusive, title: prob.title, evidence: prob.reason}
	if !prob.global {
		f.route = p.String()
	}
	r.report.add(f, actor, p.String(), prob.status)
}

func (r *runner) actor(name string) *Actor {
	for i := range r.spec.Actors {
		if r.spec.Actors[i].Name == name {
			return &r.spec.Actors[i]
		}
	}
	return nil
}

func (a *Actor) user() string {
	if a.User != "" {
		return a.User
	}
	return a.Name
}

// actorOf returns the first actor of a user or in a group.
func (r *runner) actorOf(owner string) string {
	for _, a := range r.spec.Actors {
		if a.user() == owner || slices.Contains(a.Groups, owner) {
			return a.Name
		}
	}
	return ""
}

func (r *runner) userOf(actor string) string {
	if a := r.actor(actor); a != nil {
		return a.user()
	}
	return ""
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	// By path first, so that the methods of one path stay together.
	slices.SortFunc(keys, func(a, b string) int {
		if c := strings.Compare(pathOf(a), pathOf(b)); c != 0 {
			return c
		}
		return strings.Compare(a, b)
	})
	return keys
}

func pathOf(s string) string {
	s = strings.TrimSuffix(s, fallbackMark)
	return s[strings.LastIndexAny(s, " \t")+1:]
}
