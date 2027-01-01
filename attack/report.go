package attack

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

type verdict string

const (
	held         verdict = "HELD"
	broken       verdict = "BROKEN"
	inconclusive verdict = "INCONCLUSIVE"
)

// finding is one problem. Its texts hold only names from the spec, status codes
// and fixed sentences: never response content, credentials, placeholder values
// or the text of an error.
type finding struct {
	verdict  verdict
	coverage bool // about the rules, not a successful attack
	route    string
	id       string // of a proven one, see catalog
	title    string
	evidence string
	advised  bool   // the evidence says how to repair it, so the report does not say it twice
	aside    string // what may be another thing in the next run, so it is no part of the evidence
	repeat   string
	what     []string // exactly what succeeded, in words that stay the same, if the ID alone does not say it
	inFile   string   // what the baseline has of this attack, if that is less
	news     string   // why it is new, if the ID is older
	list     []string // more lines, meant to be copied
	cwe      string
	noRule   []string // the routes in list

	before  string // the ID that this had up to v0.6.0, if that was another one
	byShows bool   // the only evidence is Request.Shows
	group   string // what may be wrong with the groups in the test

	by        attackKind // the requests that led to it, if the ID does not tell
	exception *Exception // it fits, but may have expired
	perRoute  bool       // the same on many routes, and shown as one

	actors   []string
	routes   []string // for problems that are not about one route
	statuses []int
}

type report struct {
	findings    []*finding
	held        int
	statusOnly  []string // routes where a refusal rests on a 4xx alone
	unchecked   []string // writes that were refused, perhaps too late
	mixUnclear  []string // mixed IDs were answered, and nothing tells with whose object
	mixSame     []string // mixed IDs could not be tried, because the values were equal
	mixConflict []string // mixed IDs were refused because of a version or a state
	noToken     []string // attacks without a CSRF token
	accepted    []*finding
	good        map[string][]seenAnswer // by the ID of a finding: where the answers were right

	preflight       []string // writes that a browser does not send from another site
	notAmbient      []string // writes whose login a browser does not send by itself
	publicWrite     []string
	noForeignToken  []string
	corsNotAmbient  []string // actors
	corsNotAsked    []string
	corsSimple      bool // a write with a login that needs no question of a browser
	corsOther       bool // a write that needs one, or that has no plan
	inventedNone    bool // no session cookie was recognized
	inventedUntried []string
	inventedFailed  []string // each with a status
	corsOpen        []string // read by any origin, but nothing personal was seen
	redirectUnknown []string
	redirectThere   []string // each with a name
	redirectNamed   []string
	redirectRefused []string
	redirectMore    []string
	methodUnseen    []string
	methodUntried   []string
	methodPlain     []string
	headAnswered    []string
	extraNone       []string
	extraDoubt      []string
	bodyNoLimit     []string
	bodyNetwork     []string
	bodyNone        []string
	bodyTooLarge    []string
	bodySlow        []string
	bodyEarly       []string
	hostUnproven    []string
	hostInPattern   []string
	hostOff         []string
	hostUntried     []string
	endedUntried    []string // each with a reason
	endedOthers     []string // routes that no actor of Sessions may use
	raceHeld        []string // each with its limit
	raceOneCPU      []string
	raceOneUser     []string // each with the user
	raced           []string // routes in Races that were attacked
	logUntried      bool     // Log is set, and this run is about single routes
	logLooked       []string // kinds of secrets
	logShort        []string // kinds
	logPublic       []string // kinds
	logNoPassword   []string // login forms
	logCut          bool     // the last line has no end
	slowOn          string   // the route of the slow clients
	slowLimits      []string // of the server
	getUnchecked    []string // GET without an object to look at
	countsViews     []string
	countsNothing   []string
	listUnchecked   []string
	listNoRule      []string // kinds
	listNoRead      []string // kinds
	listForAll      []string // kinds, each with its Read
	inlineScripts   []string
	existence       []string // not compared with a missing object
	notWatched      []string // kinds of login without all of Session
	roleUnseen      []string // roles that no page is for alone
	roleUntried     []string // routes for a role that TakeRole says nothing about
	livedOn         []string // logins that Within allowed to live on
	noCookie        []string // logins that keep no session ID, because they have none
	noVisitor       []string // logins that were not tried with a session from before
	otherSession    []string // logins that were not tried with the session of another user
	refusesInvented []string // logins that do not work with an invented session ID
	noAccountIn     []string
	accountAlike    []string
	accountUnsure   []string // nothing shows that the account exists
	accountPage     []string // the page after the redirect was not seen
	linkInPath      []string
	linkUntried     []string // wrong codes, each with its route
	linkShared      []string
	linkFixed       []string
	linkCrossSite   []string
	linkStored      []string
	missingUnknown  []string // keys
	missingUnsure   []string // kinds
	nobody          []string
	skipped         []string
	skippedGood     []string
	notSecure       []string
	cookieUnseen    []string // actors
	cookieUnknown   []string // actors
	exceptions      []Exception

	attacked  []string       // routes
	bySession []string       // those of them that Sessions or AccountIn names
	notTried  []string       // attacks that need an entry in Sessions, Requests or Hosts, a Link, or a Server
	heldOn    map[string]int // by route
	slowBody  bool           // a very large body took too long
	limits    timeLimits     // of the server, if there is one
	routes    int            // registered ones
	leftOut   []LeftOut      // with the routes as reports write them
	leftCount int
	fallbacks []string // tried at one address

	access       map[string][]userAccess // by route, for Spec.Snapshot
	baseline     baseline
	baselineFile string
	inBaseline   []*finding // accepted by it
	notCompared  []string   // files

	guards     []*metGuard
	leftRules  []leftRule
	otherNames []string // routes of a guard that cannot be compared with Spec.Routes

	// Code in place of a defence that a request reached: one of an attack, or any.
	ran    map[attackKind]ranOn
	ranAny ranOn
}

// add merges a finding into an equal one, so that a problem appears once.
func (r *report) add(f finding, actor, onRoute string, status int) {
	var at *finding
	for _, g := range r.findings {
		if g.verdict == f.verdict && g.route == f.route && g.title == f.title && g.evidence == f.evidence {
			at = g
		}
	}
	if at == nil {
		at = &f
		r.findings = slices.Insert(r.findings, r.placeOf(at), at)
	}
	if actor != "" && !slices.Contains(at.actors, actor) {
		at.actors = append(at.actors, actor)
	}
	if f.route == "" && onRoute != "" && !slices.Contains(at.routes, onRoute) {
		at.routes = append(at.routes, onRoute)
	}
	if status != 0 && !slices.Contains(at.statuses, status) {
		at.statuses = append(at.statuses, status)
	}
}

// placeOf puts a visitor who gets in before the others on the same route: that is the first thing to repair.
func (r *report) placeOf(f *finding) int {
	if f.id == visitorGetsIn {
		if i := slices.IndexFunc(r.findings, func(g *finding) bool {
			return g.route == f.route && slices.Contains([]string{roleMissing, ownerRole, foreignObject}, g.id)
		}); i >= 0 {
			return i
		}
	}
	return len(r.findings)
}

func (r *report) hold(route string, statusOnly bool) {
	r.held++
	r.heldOn[route]++
	if statusOnly {
		note(&r.statusOnly, route)
	}
}

// note adds a route to one of the lists.
func note(list *[]string, route string) {
	if !slices.Contains(*list, route) {
		*list = append(*list, route)
	}
}

func (r *report) count(v verdict) int {
	return len(r.shown(v))
}

// shown returns the findings as the report shows them: one that is the same on
// many routes only once.
func (r *report) shown(v verdict) []*finding {
	var out []*finding
	groups := map[string]*finding{}
	for _, f := range r.findings {
		if f.verdict != v {
			continue
		}
		if !f.perRoute || f.exception != nil {
			out = append(out, f)
			continue
		}
		key := f.id + f.evidence
		g := groups[key]
		if g == nil {
			one := *f
			one.route, one.statuses = "", nil
			g = &one
			groups[key] = g
			out = append(out, g)
		}
		g.list = append(g.list, f.route)
		for _, s := range f.statuses {
			if !slices.Contains(g.statuses, s) {
				g.statuses = append(g.statuses, s)
			}
		}
	}
	for _, g := range groups {
		slices.Sort(g.statuses)
		g.list = slices.Compact(slices.Sorted(slices.Values(g.list)))
	}
	return out
}

func (r *report) green() bool { return len(r.findings) == 0 && r.held > 0 }

// proofs returns proving as text, each line once.
func (r *report) proofs(complete *report) []string {
	var out []string
	for _, f := range r.proving(complete) {
		note(&out, f.short())
	}
	return out
}

// proving lists the findings which show that a defence was missing. The complete
// application had none of them.
//
// A finding about an answer is one only if a successful answer lost what it had in
// the complete application, and no answer of the same kind still has it. Without a
// check of permissions, those who may use a route get the same answer as before, so
// this tells the loss of a header from an error page that never had one.
func (r *report) proving(complete *report) []*finding {
	var out []*finding
	for _, f := range r.findings {
		if f.verdict != broken || f.coverage || r.known(f) {
			continue
		}
		if f.lacks() && !slices.ContainsFunc(f.statuses, func(status int) bool {
			at := seenAnswer{f.route, status}
			return status < 400 && slices.Contains(complete.good[f.id], at) && !slices.Contains(r.good[f.id], at)
		}) {
			continue
		}
		out = append(out, f)
	}
	return out
}

// counts is the first line of the report.
func (r *report) counts() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d broken, %d inconclusive, %d checks held", r.count(broken), r.count(inconclusive), r.held)
	if n := len(r.accepted); n > 0 {
		fmt.Fprintf(&b, ", %d accepted by an exception", n)
	}
	if n := len(r.inBaseline); n > 0 {
		fmt.Fprintf(&b, ", %d accepted by the baseline", n)
	}
	if r.leftCount > 0 {
		fmt.Fprintf(&b, ", %d of %d routes left out", r.leftCount, r.routes)
	}
	return b.String()
}

func (r *report) String() string {
	var b strings.Builder
	b.WriteString("gohardenx: " + r.counts() + "\n")
	for _, v := range []verdict{broken, inconclusive} {
		for _, f := range r.shown(v) {
			f.write(&b)
		}
	}
	for _, f := range r.accepted {
		b.WriteString("\nACCEPTED for now")
		f.write(&b)
	}
	if len(r.inBaseline) > 0 {
		fmt.Fprintf(&b, "\nStill broken, and accepted by %s until %s:\n", r.baselineFile, r.baseline.Until)
		for _, f := range r.inBaseline {
			fmt.Fprintf(&b, "  %s\n", f.short())
			if len(f.what) > 0 {
				fmt.Fprintf(&b, "    only: %s\n", inFileWords(f.what))
			}
		}
	}
	if r.leftCount > 0 {
		b.WriteString("\nLeft out, as LeftOut says. These attacks say nothing about them:\n")
		for _, l := range r.leftOut {
			fmt.Fprintf(&b, "  %s\n", oneLine(l.Reason))
			for _, route := range l.Routes {
				if slices.Contains(r.bySession, route) {
					route += " (but the attacks on logins used it, as Sessions or AccountIn says)"
				}
				fmt.Fprintf(&b, "    %s\n", route)
			}
		}
	}
	if len(r.leftRules) > 0 {
		b.WriteString("\nLeft out too, although they have a rule: guard checks the same one. No attack checked\nwhether it is right:\n")
		for _, l := range r.leftRules {
			fmt.Fprintf(&b, "  %s: %s\n", l.route, strings.Join(inWords(l.rule), ", "))
		}
	}
	if r.withoutRules() {
		b.WriteString("\nThe application uses guard.WithoutRules. That does not check who may open a page:\nit stays the task of the application itself.\n")
	}
	if offs := r.switchedOff(); len(offs) > 0 {
		b.WriteString("\nSwitched off in guard:\n")
		for _, o := range offs {
			fmt.Fprintf(&b, "  %s: %s\n", offInWords(o), o.Reason)
		}
	}
	list := func(title string, routes []string) {
		if len(routes) > 0 {
			fmt.Fprintf(&b, "\n%s:\n  %s\n", title, strings.Join(routes, "\n  "))
		}
	}
	list("Trusted origins in guard", r.trusted())
	list("Other time limits in guard than those of the server", r.otherTimes())
	list("guard serves these, as it names them. It sees other addresses than the attacks used, so\nnothing shows whether Routes has them all. Compare the two lists yourself", r.otherNames)
	list("Held by a 4xx alone, no proof text to look for (see Request.Shows)", r.statusOnly)
	list("Refused, but not checked whether the write took effect all the same.\nNot even an allowed write shows a change through Object.Read", r.unchecked)
	list("An own ID together with one of another user was answered without an error.\nNothing shows whose data it was: look at such an answer once yourself", r.mixUnclear)
	list("An own ID together with one of another user was not tried.\nNew returned the same value for both users", r.mixSame)
	list("An own ID together with one of another user was refused with 409, 412 or 428.\nThat may be about a version or a state, and not about whose object it is", r.mixConflict)
	list("Attacked without a CSRF token, as Token.FromFor says", r.noToken)
	list("Not attacked from another site: a browser asks the application first (CORS),\nand the answer allows no foreign origin that was tried", r.preflight)
	list("Not attacked from another site: a browser does not send the login by itself", r.notAmbient)
	list("Not attacked from another site: public", r.publicWrite)
	list("Attacked from another site without the CSRF token of an attacker, because\nno other actor gets one", r.noForeignToken)
	list("Another origin may read these with the login of a user (CORS), but no personal\ndata was recognized. Allow only origins that you know", r.corsOpen)
	list("CORS was not checked here, because OPTIONS may reach a route that is left out or\nhas no rule. Give that route a rule", r.corsNotAsked)
	if r.corsSimple && !r.corsOther {
		fmt.Fprintf(&b, "\nNot tried whether another origin may send a write with CORS (%s): every\nwrite that somebody may use is a form or has no body, and a browser sends those without\nasking. %s and %s try them.\n",
			foreignWrite, crossSiteWrite, subdomainWrite)
	}
	list("CORS was not checked for reading, because a browser does not send the login by\nitself. This is about the logins of", r.corsNotAmbient)
	if slices.Contains(r.notTried, foreignHostAnswered) {
		b.WriteString("\nNot tried whether the application answers for a foreign host. Set Spec.Hosts to its names.\n")
	}
	list("Time limits of the server, as a visitor to "+r.slowOn+" met them", r.slowLimits)
	if slices.Contains(r.notTried, slowHeaders) && !slices.ContainsFunc(r.skipped, func(s string) bool { return strings.HasPrefix(s, SlowClients+": ") }) {
		b.WriteString("\nNot tried with slow clients. Give attack.Server the http.Server that your program starts.\n")
	}
	list("Not tried with a foreign host, because the ordinary answer shows neither the text in\nSees nor a marker. Set Request.Shows", r.hostUnproven)
	list("Not tried with a foreign host, because the pattern names the host", r.hostInPattern)
	list("Not tried with a foreign host, because the check is switched off here in guard", r.hostOff)
	list("Not tried with a foreign host, because it may reach a route that is left out or has no\nrule. Give that route a rule", r.hostUntried)
	list("These redirect, and none of the usual parameters changed where to. If another\none does, name it in Request.RedirectIn", r.redirectUnknown)
	list("These redirect, and the ordinary request already has a usual parameter that may say\nwhere to go. Another address in it was not tried, or led to an error: the request may\nneed its value. If it does say that, name it in Request.RedirectIn", r.redirectThere)
	list("RedirectIn had no effect: the answer did not lead to a page of the application.\nCheck the names. They are tried in the query, in a form and at the top of a\nJSON object, not inside another field, and only the Location header counts", r.redirectNamed)
	list("These answered with an error when the usual parameters were added that say where\nto go. So none was tried. If one does, name it in Request.RedirectIn", r.redirectRefused)
	list(fmt.Sprintf("More than %d usual parameters change where these lead, and the others were not\ntried. Name them in Request.RedirectIn", maxRedirects), r.redirectMore)
	list("Not tried with another method that names this one, such as POST with\nX-HTTP-Method-Override: no allowed write shows a change through Object.Read", r.methodUnseen)
	list("Not tried with every method that could name this one, because the other method\nmay reach a route that is left out or has no rule. Give that route a rule", r.methodUntried)
	list("These changed the object with another method, and without naming the one of the\nroute. So naming it proved nothing, but this may be a hole of its own: whoever is\nnamed here was refused by the route, or is a form on another website. If Routes\ndoes not have a route with this method, add it with a rule", r.methodPlain)
	list("GET is refused, and HEAD is answered without an error. The answer to HEAD has\nno content, so that proves nothing: look at it once yourself", r.headAnswered)
	list("Not tried whether these store a field that the user must not set, such as a\nrole. Name one in Request.Extra", r.extraNone)
	list("A field in Extra had no effect, but that proves little", r.extraDoubt)
	list("Not tried with a very large body. Set Request.MaxBody", r.bodyNoLimit)
	list("Not tried with a very large body, because only attack.Handler shows how much\nthe application reads", r.bodyNetwork)
	list("Not tried with a very large body, because Requests has no Body for them", r.bodyNone)
	list(fmt.Sprintf("Not tried with a very large body, because MaxBody is more than %d MiB", mostBody>>20), r.bodyTooLarge)
	list("Not tried with a very large body, because one took too long before", r.bodySlow)
	list("These stopped reading a very large body long before MaxBody. Either their limit\nis lower, and so should MaxBody be, or they refused it for another reason", r.bodyEarly)
	list("Not checked whether this GET changes something: no object with a Read", r.getUnchecked)
	list("This GET changes numbers or times, as CountsViews says", r.countsViews)
	list("CountsViews is set, but no change was seen", r.countsNothing)
	list("Not checked for objects of other users, because no object of the actor's own\nis visible there", r.listUnchecked)
	list("Lists were not checked for these objects: Rules has no entry for their Read", r.listNoRule)
	list("Lists were not checked for these objects: they have no Read. If only a list shows\nthem, name it in Read, and let its rule be access.Owner. With guard.WithRules, that\nneeds an Off for \"owner\" on the list too", r.listNoRead)
	list("Lists were not checked for these objects: Read is a page without an ID, and its\nrule lets others see all of them. If users see only their own there, let the rule\nbe access.Owner. With guard.WithRules, that needs an Off for \"owner\" on it too", r.listForAll)
	list("Nobody may use these, as the rules say. Only one address of each was tried.\nIf such a route works for somebody, its rule is wrong", r.nobody)
	list("What no other route serves. Only one address was tried", r.fallbacks)
	list("Not checked whether a refused actor can tell that the object exists. Set\nMissing in Objects, or RevealsExistence in the rule", r.existence)
	list("Not checked what happens to a login afterwards. Set it in Sessions", r.notWatched)
	list("Not checked whether a role that was taken away still works, because no GET\nroute without an object is for this role alone", r.roleUnseen)
	list("Not tried whether these still open after the role was taken away. That is only\ntried for a GET without an object that is for this role alone", r.roleUntried)
	list("These did not end at once, but in time", r.livedOn)
	list("Not tried with a login that is over", r.endedUntried)
	list("Not tried with a login that is over, because no Actor in Sessions may use these", r.endedOthers)
	list("Not tried whether a login keeps a session ID from before, because no cookie\nsigns the user in after it", r.noCookie)
	list("Not tried whether a login keeps a session ID that the application gave before it,\nbecause no page gave a visitor one. If one does, it must be in Routes and not in\nLeftOut, and Request.Params must fill its placeholders", r.noVisitor)
	list("Not tried whether a login keeps the session of another user", r.otherSession)
	list("Not tried whether a login keeps a session ID that was invented, because the\napplication signs nobody in who sends one, and does so without it", r.refusesInvented)
	list("Not checked whether an answer tells that an account exists. Set\nRequest.AccountIn on the login form", r.noAccountIn)
	list("The answers for an account and for an invented one were the same: the\nstatus, the redirect, the names of the cookies and the body. How long they took and\nthe other headers were not compared", r.accountAlike)
	list("Without PasswordIn, nothing shows that the account in AccountIn exists, or that\nthe request got that far. If it does not exist, these answers prove nothing", r.accountUnsure)
	list("The answers for an account and for an invented one were redirects to a page that\nRoutes does not have for GET. A message there was not seen", r.accountPage)
	list("Not checked who gets in without the code, because it is a part of the path", r.linkInPath)
	list("Not tried with every wrong code", r.linkUntried)
	list("All objects of one user have the same code here, so whoever has it can open each of\nthem. Tried with the code of another user instead", r.linkShared)
	list("All codes begin with the same name, version or header. Not tried whether another one\nis accepted there", r.linkFixed)
	list("Not attacked from another site with the code, because whoever knows it needs no\nlogin", r.linkCrossSite)
	list("Opened with a secret code, and a cache may store it (no Cache-Control: no-store)", r.linkStored)
	list("Read answers for Object.Missing without an error. Check that no such object exists", r.missingUnsure)
	list("Object.Missing has keys that New does not return. They may be misspelled", r.missingUnknown)
	list("The Content-Security-Policy allows inline scripts ('unsafe-inline'), so it does\nnot stop a script that somebody puts into the page", r.inlineScripts)
	if r.inventedNone {
		b.WriteString("\nNot tried with an invented session cookie: no cookie was recognized that signs an actor\nin. Tokens in a header are not tried.\n")
	}
	list("Not tried with an invented session cookie, because the request needs a CSRF token,\nor because it no longer worked at the end of the run", r.inventedUntried)
	list("An invented session cookie led to an error here. LoginCheck had the same one with it, or\nthis page without it. So nothing shows whether these refuse it", r.inventedFailed)
	list(fmt.Sprintf("Ten rounds of %d requests at the same moment did not get past the limit. If there is\nless time between the check and the write, it can still happen", raceRequests), r.raceHeld)
	list("This test has only one processor (GOMAXPROCS=1), so requests at the same moment go\none after the other more often, and these attacks find less", r.raceOneCPU)
	list("One user sent all of these requests. An application may let in only one request of a\nuser at a time, and then nothing shows whether the limit holds between users. Name a\nsecond user in Race.Actors", r.raceOneUser)
	if r.logUntried {
		b.WriteString("\nNot tried here whether a secret is in the log. Prove tries it.\n")
	}
	list("Looked for these in the log, whole and in the usual forms. A part of one, and other\nplaces such as a file or another service, were not looked at", r.logLooked)
	list(fmt.Sprintf("Not looked for in the log, because these are shorter than %d characters in this test", shortestSecret), r.logShort)
	list("Not looked for in the log, because several users have the same, or it is the name or\nthe Sees of one", r.logPublic)
	list("The password of these login forms is not known, so nobody looked for it in the log.\nSet Request.AccountIn and PasswordIn", r.logNoPassword)
	if r.logCut {
		b.WriteString("\nThe log does not end with a whole line. If it is written through a buffer, let Log flush\nthat first: a secret may be in the part that is missing.\n")
	}
	list("Skipped, as NotChecked says", r.skipped)
	list("Skipped, although every answer has it. NotChecked may not need it", r.skippedGood)
	list("The session cookie has no Secure here. That is right only without HTTPS:\nsee Target.WithHTTPS", r.notSecure)
	list("The flags of the session cookie were not checked, because no answer set it.\nAttack the route of the login form too, or set Session.SignIn. This is about the\nlogins of", r.cookieUnseen)
	list("The session cookie was not recognized, so its flags were not checked: no\ncookie is enough alone, and none is needed. This is about the logins of", r.cookieUnknown)
	list("Not compared, because of the findings above", r.notCompared)
	list("Nothing is left in this baseline. Remove Spec.Baseline and the file", r.emptyBaseline())
	if r.green() {
		b.WriteString("\nThese attacks did not succeed. That is not proof that the application is secure.\n")
	}
	return b.String()
}

// lacks reports whether the finding is about something that an answer should have had.
func (f *finding) lacks() bool {
	return f.perRoute && f.id != foreignRead && f.id != foreignHostAnswered
}

// provenByShows is the evidence if nothing but Request.Shows tells of a success.
const provenByShows = "the response contained the text in Shows, which only a successful response has"

// perhapsRefused says why such a success may be none, if its status is that of an error. It is no part
// of the evidence, because an Exception repeats that word for word.
func (f *finding) perhapsRefused() string {
	i := slices.IndexFunc(f.statuses, func(status int) bool { return status >= 400 })
	if !f.byShows || i < 0 {
		return ""
	}
	return fmt.Sprintf("%d is the status of an error. The page of a refusal may have the text in Shows too, for example in a menu; then choose a text "+
		"that only a successful response has. If that is not the reason, the request worked although the status says no", f.statuses[i])
}

// short is a finding in one line.
func (f *finding) short() string { return f.id + "  " + f.route + ": " + f.title }

func (f *finding) write(b *strings.Builder) {
	fmt.Fprintf(b, "\n%s  ", f.verdict)
	if f.id != "" {
		fmt.Fprintf(b, "%s  ", f.id)
	}
	if f.route != "" {
		fmt.Fprintf(b, "%s: ", f.route)
	}
	b.WriteString(f.title)
	if f.cwe != "" {
		fmt.Fprintf(b, " [%s]", f.cwe)
	}
	b.WriteString("\n")
	line := func(name, text string) {
		if text != "" {
			fmt.Fprintf(b, "  %-9s %s\n", name+":", text)
		}
	}
	line("actors", strings.Join(f.actors, ", "))
	codes := make([]string, len(f.statuses))
	for i, s := range f.statuses {
		codes[i] = strconv.Itoa(s)
	}
	line("status", strings.Join(codes, ", "))
	label := "evidence"
	if f.verdict == inconclusive {
		label = "reason"
	}
	line(label, f.evidence)
	line("note", f.perhapsRefused())
	line("note", f.group)
	line("note", f.aside)
	line("baseline", f.inFile)
	line("repeat", f.repeat)
	if e := attackByID(f.id); e != nil && f.verdict == broken && f.exception == nil && !f.advised {
		line("repair", e.Repair)
	}
	line("routes", strings.Join(f.routes, ", "))
	if f.exception != nil {
		name := "until"
		if f.exception.expired() {
			name = "expired"
		}
		line(name, f.exception.Until)
		line("because", oneLine(f.exception.Reason))
	}
	if f.verdict == broken && f.exception == nil {
		if e := attackByID(f.id); f.news != "" {
			line("new", f.news)
		} else if e.Since != firstRelease {
			line("new", "this attack is new in "+e.Since+", so a test that was green before can fail now")
		}
	}
	if f.perRoute && len(f.list) > 0 {
		text := "one Exception for each route: Route is a line below, ID is " + f.id + ", without Actors"
		if len(f.what) > 0 {
			text += ", and Evidence is the line above"
		}
		line("accept", text)
	}
	if len(f.list) > 0 {
		fmt.Fprintf(b, "\n\t%s\n", strings.Join(f.list, "\n\t"))
	}
}
