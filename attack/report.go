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
	repeat   string
	list     []string // more lines, meant to be copied
	cwe      string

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

	preflight      []string // writes that a page of another site cannot send
	notAmbient     []string // writes whose login a browser does not send by itself
	publicWrite    []string
	noForeignToken []string
	getUnchecked   []string // GET without an object to look at
	countsViews    []string
	countsNothing  []string
	listUnchecked  []string
	listNoRule     []string // kinds
	missingUnknown []string // keys
	missingUnsure  []string // kinds
	nobody         []string
	skipped        []string
	skippedGood    []string
	notSecure      []string
	cookieUnseen   []string // actors
	cookieUnknown  []string // actors
	exceptions     []Exception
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
		r.findings = append(r.findings, at)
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

func (r *report) hold(route string, statusOnly bool) {
	r.held++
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
		g := groups[f.id]
		if g == nil {
			one := *f
			one.route, one.statuses = "", nil
			g = &one
			groups[f.id] = g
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

// proofs lists the findings which show that a defence was missing. The complete
// application had none of them.
//
// A finding about an answer is one only if a successful answer lost what it had in
// the complete application, and no answer of the same kind still has it. Without a
// check of permissions, those who may use a route get the same answer as before, so
// this tells the loss of a header from an error page that never had one.
func (r *report) proofs(complete *report) []string {
	var out []string
	for _, f := range r.findings {
		if f.verdict != broken || f.coverage || r.known(f) {
			continue
		}
		if f.perRoute && !slices.ContainsFunc(f.statuses, func(status int) bool {
			at := seenAnswer{f.route, status}
			return status < 400 && slices.Contains(complete.good[f.id], at) && !slices.Contains(r.good[f.id], at)
		}) {
			continue
		}
		note(&out, f.id+"  "+f.route+": "+f.title)
	}
	return out
}

func (r *report) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "gohardenx: %d broken, %d inconclusive, %d checks held",
		r.count(broken), r.count(inconclusive), r.held)
	if n := len(r.accepted); n > 0 {
		fmt.Fprintf(&b, ", %d accepted by an exception", n)
	}
	b.WriteString("\n")
	for _, v := range []verdict{broken, inconclusive} {
		for _, f := range r.shown(v) {
			f.write(&b)
		}
	}
	for _, f := range r.accepted {
		b.WriteString("\nACCEPTED for now")
		f.write(&b)
	}
	list := func(title string, routes []string) {
		if len(routes) > 0 {
			fmt.Fprintf(&b, "\n%s:\n  %s\n", title, strings.Join(routes, "\n  "))
		}
	}
	list("Held by a 4xx alone, no proof text to look for (see Request.Shows)", r.statusOnly)
	list("Refused, but not checked whether the write took effect all the same.\nNot even an allowed write shows a change through Object.Read", r.unchecked)
	list("An own ID together with one of another user was answered without an error.\nNothing shows whose data it was: look at such an answer once yourself", r.mixUnclear)
	list("An own ID together with one of another user was not tried.\nNew returned the same value for both users", r.mixSame)
	list("An own ID together with one of another user was refused with 409, 412 or 428.\nThat may be about a version or a state, and not about whose object it is", r.mixConflict)
	list("Attacked without a CSRF token, as Token.FromFor says", r.noToken)
	list("Not attacked from another site: a browser asks the application first (CORS),\nand gohardenx does not check that answer", r.preflight)
	list("Not attacked from another site: a browser does not send the login by itself", r.notAmbient)
	list("Not attacked from another site: public", r.publicWrite)
	list("Attacked from another site without the CSRF token of an attacker, because\nno other actor gets one", r.noForeignToken)
	list("Not checked whether this GET changes something: no object with a Read", r.getUnchecked)
	list("This GET changes numbers or times, as CountsViews says", r.countsViews)
	list("CountsViews is set, but no change was seen", r.countsNothing)
	list("Not checked for objects of other users, because no object of the actor's own\nis visible there", r.listUnchecked)
	list("Lists were not checked for these objects: Rules has no entry for their Read", r.listNoRule)
	list("Nobody may use these, as the rules say. Only one address of each was tried.\nIf such a route works for somebody, its rule is wrong", r.nobody)
	list("Read answers for Object.Missing without an error. Check that no such object exists", r.missingUnsure)
	list("Object.Missing has keys that New does not return. They may be misspelled", r.missingUnknown)
	list("Skipped, as SkipChecks says", r.skipped)
	list("Skipped, although every answer has it. SkipChecks may not be needed", r.skippedGood)
	list("The session cookie has no Secure here. That is right only without HTTPS:\nsee Target.WithHTTPS", r.notSecure)
	list("The flags of the session cookie were not checked, because no answer set it.\nAttack the route of the login form too. This is about the logins of", r.cookieUnseen)
	list("The session cookie was not recognized, so its flags were not checked: no\ncookie is enough alone, and none is needed. This is about the logins of", r.cookieUnknown)
	if r.green() {
		b.WriteString("\nThese attacks did not succeed. That is not proof that the application is secure.\n")
	}
	return b.String()
}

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
	line("repeat", f.repeat)
	line("routes", strings.Join(f.routes, ", "))
	if f.exception != nil {
		name := "until"
		if f.exception.expired() {
			name = "expired"
		}
		line(name, f.exception.Until)
		line("because", oneLine(f.exception.Reason))
	}
	if f.perRoute && len(f.list) > 0 {
		line("accept", "one Exception for each route: Route is a line below, Finding is "+f.id+", without Actors")
	}
	if len(f.list) > 0 {
		fmt.Fprintf(b, "\n\t%s\n", strings.Join(f.list, "\n\t"))
	}
}
