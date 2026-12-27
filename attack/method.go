package attack

import (
	"cmp"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
)

// Some frameworks let a request name another method than the one it has, because an HTML form
// knows only GET and POST. If a check looks at the method before that name counts, the
// request gets past it.

const methodField = "_method"

var methodHeaders = []string{"X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"}

// naming sends the request of a route with another method, and names the right one.
type naming struct {
	method string // that the request has
	form   bool   // named in the fields of a form, otherwise in the headers and the query
	plain  bool   // not named at all, to compare
}

// in changes the request of a route with the method name.
func (n *naming) in(s session, q Request, name string) (session, Request) {
	q = q.withoutName()
	if n.method == http.MethodGet && q.Body.kind() == formBody {
		s.formInQuery = true // many frameworks do not look for a form in the body of a GET
	} else if n.form && n.method == http.MethodGet {
		q.Body = Body{} // no other form can be sent with GET
	}
	if n.plain {
		return s, q
	}
	if n.form && n.method != http.MethodGet && q.Body.takesFields() {
		q.Body = q.Body.withField(methodField, name)
	}
	if !n.form || s.forged != nil { // the address of a form can have a query
		if q.Query == nil {
			q.Query = map[string]string{}
		}
		q.Query[methodField] = name
	}
	if !n.form {
		for _, h := range methodHeaders {
			q.Header[h] = name
		}
	}
	return s, q
}

// withoutName removes a method that the Spec itself names. Otherwise the comparison would name it too.
func (q Request) withoutName() Request {
	header := map[string]string{}
	for k, v := range q.Header {
		if !slices.ContainsFunc(methodHeaders, func(h string) bool { return strings.EqualFold(h, k) }) {
			header[k] = v
		}
	}
	q.Header = header
	q.Query = maps.Clone(q.Query)
	delete(q.Query, methodField)
	if q.Body.kind() == formBody {
		fields := strings.Split(q.Body.Data, "&")
		q.Body.Data = strings.Join(slices.DeleteFunc(fields, func(f string) bool { return strings.HasPrefix(f, methodField+"=") }), "&")
	}
	return q
}

// text says where the method is named in a request with this body.
func (n *naming) text(name string, b Body, forged bool) string {
	inForm := n.method != http.MethodGet && b.takesFields()
	switch {
	case n.form && inForm && forged:
		return methodField + "=" + name + " in the form and in its address"
	case n.form && inForm:
		return methodField + "=" + name + " in the form"
	case n.form:
		return methodField + "=" + name + " in the address"
	}
	return name + " in " + strings.Join(methodHeaders, ", ") + " and " + methodField
}

// takesFields reports whether a field of a form can be added.
func (b Body) takesFields() bool {
	return b.kind() == formBody || b.Data == "" && b.ContentType == ""
}

// attackOverride repeats a write that was refused, with another method that names the right
// one, as everybody who was refused, so that the order of Actors does not matter. Then a form
// on another site sends it as somebody who may use the route.
func (r *runner) attackOverride(pl plan, got, turnedAway []success) {
	p := pl.pattern
	if got[0].cell.name == Anonymous {
		return // attackCrossSite lists what is public, and anybody else may use it as well
	}
	if !slices.ContainsFunc(got, func(g success) bool { return g.out.changed }) {
		note(&r.report.methodUnseen, p.String())
		return
	}
	var ways []naming
	if p.method != http.MethodPost {
		ways = append(ways, naming{method: http.MethodPost})
		if pl.request.Body.takesFields() {
			ways = append(ways, naming{method: http.MethodPost, form: true})
		}
	}
	ways = append(ways, naming{method: http.MethodGet})
	safe, found := true, overrides{}
	for _, s := range turnedAway {
		for _, n := range ways { // all of them, because one may be accepted already
			safe = r.nameMethod(pl, s.cell, n, found) == noEffect && safe
		}
		// Such a refusal may come from the defence against CSRF.
		safe = safe && !slices.Contains(pl.strange, s.cell.name)
	}
	for _, method := range sortedKeys(found) {
		r.reportOverride(found[method])
	}
	if v := r.victim(got); v != nil && len(found) == 0 {
		for _, method := range []string{http.MethodPost, http.MethodGet} {
			if method == p.method {
				continue // attackCrossSite
			}
			c := v.cell
			c.forged = &forged{origin: crossSite, fetch: "cross-site"}
			if method == http.MethodGet {
				c.forged.origin = "" // a browser does not send it with a form that uses GET
			}
			abroad := overrides{}
			result := r.nameMethod(pl, c, naming{method: method, form: true}, abroad)
			if safe = safe && result == noEffect; result == tookEffect {
				r.reportOverride(abroad[method])
				break
			}
		}
	} else if len(turnedAway) == 0 {
		return // nothing was tried
	}
	if safe {
		r.report.hold(p.String(), false)
	}
}

type effect int

const (
	noEffect effect = iota
	tookEffect
	notKnown // reported or listed
)

// overrides are the findings by the method that the request had. Each has all ways to name the other one.
type overrides map[string]*override

type override struct {
	finding
	ways   []string
	after  string // the rest of the evidence
	actors []string
	status []int
}

func (r *runner) reportOverride(o *override) {
	o.evidence += ". It was named with " + strings.Join(o.ways, "; ") + o.after
	for i, actor := range o.actors {
		r.report.add(o.finding, actor, "", o.status[i])
	}
}

// nameMethod sends the request of a cell in one of the ways, and notes it if that changes
// the object and the same request without the name does not.
func (r *runner) nameMethod(pl plan, c cell, n naming, found overrides) effect {
	p := pl.pattern
	send := func(kind attackKind) (outcome, *problem) {
		clear(r.alive) // the last request may have weakened a login
		c.allowed, c.named, c.as = false, &n, kind
		out := r.attempt(pl, c)
		if out.problem == nil && !out.changed && cannotJudge(out.status) {
			out.problem = failedFor("a request that names another method, or the same one without that name,", out.status)
		}
		return out, out.problem
	}
	kind := onMethod
	if c.forged != nil {
		kind = onMethodForged
	}
	out, prob := send(kind)
	switch {
	case out.untried:
		note(&r.report.methodUntried, p.String())
		return notKnown
	case prob != nil:
		r.undecided(p, *prob, c.name)
		return notKnown
	case !out.changed || r.countsViews(p.withMethod(n.method)) && out.seen.numbersOnly():
		return noEffect
	}
	named := n
	n.plain = true
	switch again, prob := send(forComparison); {
	case prob != nil:
		r.undecided(p, *prob, c.name)
		return notKnown
	case again.changed:
		who := c.name
		if c.forged != nil {
			who += ", from another website"
		}
		note(&r.report.methodPlain, p.String()+": "+n.method+" as "+who)
		return notKnown
	}
	o := found[named.method]
	if o == nil {
		o = &override{finding: proven(otherMethod, p.String())}
		found[named.method] = o
	}
	f := &o.finding
	f.by = kind
	with := named.text(p.method, pl.request.Body, c.forged != nil)
	note(&o.ways, with)
	o.actors, o.status = append(o.actors, c.name), append(o.status, out.status)
	what := named.method + " with " + with
	f.evidence = fmt.Sprintf("the object was changed or gone when %s read it back, after a %s request that names %s, and not after the same request without that name",
		r.readerText(pl.primary), named.method, p.method)
	repeat := fmt.Sprintf("%s as %s, with %s (credentials omitted)", p.withMethod(named.method), c.name, with)
	if c.forged != nil {
		what += ", from another website"
		o.after = ". A form on another website can send it; a SameSite cookie may keep a browser from that, which cannot be seen here"
		repeat += ", from another website"
	}
	note(&f.what, what)
	f.repeat = cmp.Or(f.repeat, repeat)
	return tookEffect
}

func (r *runner) countsViews(p pattern) bool {
	return p.method == http.MethodGet && r.requestFor(p).CountsViews
}

// mayReachOther reports whether a request with another method may reach a route that was
// left out or has no rule.
func (r *runner) mayReachOther(p pattern, params Params) bool {
	for _, s := range r.spec.Routes {
		if q, err := parsePattern(s); err == nil && q == p {
			return !r.hasRule(p)
		}
	}
	_, host := r.spec.Target.origin(p)
	return r.untested(p, host, p.fill(params))
}

// tryHead sends HEAD where GET was refused. An answer has no content, so this never proves
// that somebody got in.
func (r *runner) tryHead(pl plan, turnedAway []success) {
	r.reuse = true // this never says that something was refused, so an earlier login will do
	defer func() { r.reuse = false }()
	for _, s := range turnedAway {
		if s.out.status < 300 || cannotJudge(s.out.status) {
			continue // the status tells no refusal here
		}
		c := s.cell
		c.as, c.named = forComparison, &naming{method: http.MethodHead, plain: true}
		out := r.request(pl, c, nil, nil)
		if out.problem == nil && cannotJudge(out.status) {
			out.problem = failedFor("HEAD, where GET is refused,", out.status)
		}
		switch {
		case out.problem != nil:
			r.undecided(pl.pattern, *out.problem, c.name)
		case out.status < 300 && !out.untried:
			note(&r.report.headAnswered, pl.pattern.String()+" as "+c.name)
		}
	}
}
