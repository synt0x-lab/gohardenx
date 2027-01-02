package attack

import (
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
)

// CORS. A page of another origin may send almost any request, but its browser shows it the
// answer only if the application allows that origin. The browser also asks before it sends
// what no form can send. An application that allows every origin together with the login
// gives this away.

// foreignOrigins returns origins that belong to somebody else. Two of them only look like the
// application to a check that compares the beginning or the end.
func foreignOrigins(scheme, host string) []string {
	out := []string{crossSite, "null"}
	name := (&url.URL{Host: host}).Hostname()
	if strings.Contains(name, ":") {
		return out // no name can begin with an IPv6 address
	}
	out = append(out, scheme+"://"+name+".attacker.example")
	if _, err := netip.ParseAddr(name); err != nil { // no name ends with an IPv4 address either
		out = append(out, scheme+"://attacker"+host)
	}
	return out
}

// withoutPort leaves out the port of the application in an origin that was made from its name. In a test, it
// is often another one in each run, and the text must stay the same.
func (r *runner) withoutPort(p pattern, text string) string {
	_, host := r.spec.Target.origin(p)
	name := (&url.URL{Host: host}).Host
	if at := strings.LastIndexByte(name, ':'); at > strings.LastIndexByte(name, ']') {
		return strings.ReplaceAll(text, "attacker"+name, "attacker"+name[:at])
	}
	return text
}

// opensTo reports whether a browser gives a page of this origin an answer to a request that
// was sent with the login. A header that is there twice counts as none.
func opensTo(h http.Header, origin string) bool {
	is := func(name, want string) bool { v := h.Values(name); return len(v) == 1 && v[0] == want }
	return is("Access-Control-Allow-Origin", origin) && is("Access-Control-Allow-Credentials", "true")
}

// lists reports whether a header names something in a list. With a login, * is only a name.
func lists(h http.Header, header, want string, same func(a, b string) bool) bool {
	for v := range strings.SplitSeq(strings.Join(h.Values(header), ","), ",") {
		if same(strings.TrimSpace(v), want) {
			return true
		}
	}
	return false
}

// sentUnasked reports whether a browser sends this write from another origin without asking first.
func (q Request) sentUnasked(p pattern) bool {
	return p.method == http.MethodPost && len(q.askedHeaders()) == 0
}

// askedHeaders returns the names of the headers that a browser asks for first.
func (q Request) askedHeaders() []string {
	var out []string
	if q.Body.Data != "" && !q.Body.asForm() {
		out = append(out, "content-type")
	}
	for name := range q.Header {
		if name = strings.ToLower(name); !simpleHeader(name) && !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// asForm reports whether a form can send this kind of body.
func (b Body) asForm() bool {
	kind, _, _ := strings.Cut(b.ContentType, ";")
	return slices.Contains([]string{"", formType, "multipart/form-data", "text/plain"}, strings.ToLower(strings.TrimSpace(kind)))
}

func simpleHeader(name string) bool {
	return slices.Contains([]string{"accept", "accept-language", "content-language"}, strings.ToLower(name))
}

// victim returns the first of these actors whose login a browser sends by itself, and prefers
// one whose success could be seen. It does not sign anybody in.
func (r *runner) victim(got []success) *success {
	var out *success
	for i, g := range got {
		if len(ambient(r.last[g.cell.name])) > 0 && (out == nil || !out.out.evident() && g.out.evident()) {
			out = &got[i]
		}
	}
	return out
}

// attackCORS is called for each route with the allowed actors who got through.
func (r *runner) attackCORS(pl plan, got []success) {
	p := pl.pattern
	switch {
	case p.method == http.MethodGet:
		r.readAsOrigin(pl, got)
	case !p.writes(), got[0].cell.name == Anonymous:
		// attackCrossSite lists what is public.
	default:
		if v := r.victim(got); v != nil {
			r.writeAsOrigin(pl, *v)
		} else if p.method != http.MethodPost { // attackCrossSite lists the others
			note(&r.report.notAmbient, p.String())
		}
	}
}

// readAsOrigin asks for a page as another origin does, with the login of a user.
func (r *runner) readAsOrigin(pl plan, got []success) {
	r.reuse = true // nobody is refused here, so an earlier login will do
	defer func() { r.reuse = false }()
	p := pl.pattern
	public := pl.coded || r.isPublic(p) // whoever knows the code can read the page without a login
	var c cell
	if v := r.victim(got); v != nil {
		c = v.cell
	} else if public {
		c = cell{name: r.spec.Actors[0].Name, owner: got[0].cell.owner}
		for _, a := range r.spec.Actors {
			if len(ambient(r.last[a.Name])) > 0 {
				c.name = a.Name
				break
			}
		}
	} else {
		for _, g := range got {
			note(&r.report.corsNotAmbient, g.cell.name)
		}
		return
	}
	// One object is enough, because nothing is written.
	marker := newMarker()
	created, prob := r.create(pl, c.name, c.owner, marker)
	if prob != nil {
		r.undecided(p, *prob, c.name)
		return
	}
	params, missing := pl.resolve(created)
	if missing != "" {
		return // reported already
	}
	s, prob := r.signIn(c.name, false)
	if prob != nil {
		r.undecided(p, *prob, c.name)
		return
	}
	login := ambient(s)
	if len(login) == 0 {
		note(&r.report.corsNotAmbient, c.name)
		return
	}
	s.auth = withHeader(login)
	q, open := pl.request.withoutBody(), false
	for i, origin := range foreignOrigins(r.spec.Target.origin(p)) {
		if pl.coded && i > 0 { // the code may work only once
			if created, prob = r.create(pl, c.name, c.owner, marker); prob != nil {
				r.undecided(p, *prob, c.name)
				return
			}
			params, _ = pl.resolve(created)
		}
		allowed, ok := r.preflight(pl, q, params, origin, c.name)
		if !ok {
			return
		}
		if !allowed {
			continue
		}
		s.forged = &forged{origin: origin, fetch: "cross-site", cors: true}
		r.kind = onCORS
		out, prob := r.send(s, p, params, q, "")
		r.kind = ""
		if prob == nil && cannotJudge(out.status) {
			prob = failedFor("a request from another origin", out.status)
		}
		if prob != nil {
			r.undecided(p, *prob, c.name)
			return
		}
		if !opensTo(out.header, origin) {
			continue
		}
		if !personal(public, got, s.actor, params, out) && (public || pl.primary == "" || !out.shows(marker, created[pl.primary])) {
			open = true
			continue
		}
		f := proven(foreignRead, p.String())
		f.perRoute = true
		f.what = []string{"Origin: " + r.withoutPort(p, origin)}
		f.evidence = "the answer allows " + f.what[0] + " together with the login, and it holds the text in Sees or the marker of an object"
		f.repeat = "one of these with Origin: " + origin + ", as somebody who may use it (credentials omitted)"
		r.report.add(f, "", "", out.status)
		return
	}
	if open {
		note(&r.report.corsOpen, p.String())
		return
	}
	r.report.hold(p.String(), false)
}

// personal reports whether an answer holds the text in Sees, other than as a part of its own
// address, and a visitor without a login does not get it.
func personal(public bool, got []success, a *Actor, params Params, res exchange) bool {
	body := res.body
	for _, v := range params {
		if res.status >= 300 && strings.Contains(v, a.Sees) {
			body = strings.ReplaceAll(body, v, "")
		}
	}
	return strings.Contains(body, a.Sees) && (!public || !got[0].out.contains(a.Sees))
}

func failedFor(what string, status int) *problem {
	p := &problem{title: what + " ended in an error", status: status, reason: "a server error, a timeout or a rate limit is not a refusal"}
	if status == http.StatusTooManyRequests {
		p.reason = "a rate limit is not a refusal; raise it in the test"
	}
	return p
}

// preflight sends the question that a browser sends first, if it sends one, and says whether
// the browser goes on. If ok is false, that was reported or listed.
func (r *runner) preflight(pl plan, q Request, params Params, origin, actor string) (allowed, ok bool) {
	p, headers := pl.pattern, q.askedHeaders()
	simple := p.method == http.MethodGet || p.method == http.MethodPost
	if simple && len(headers) == 0 {
		return true, true
	}
	_, host := r.spec.Target.origin(p)
	if r.untestedOptions(p, host, p.fill(params)) {
		note(&r.report.corsNotAsked, p.String())
		return false, false
	}
	q.Body, q.Header = Body{}, map[string]string{"Access-Control-Request-Method": p.method}
	if len(headers) > 0 {
		q.Header["Access-Control-Request-Headers"] = strings.Join(headers, ",")
	}
	r.kind, r.asked = onCORS, p.String()
	res, prob := r.send(session{forged: &forged{origin: origin, fetch: "cross-site", cors: true}}, p.withMethod(http.MethodOptions), params, q, "")
	r.kind, r.asked = "", ""
	if prob == nil && cannotJudge(res.status) {
		prob = failedFor("the question of a browser before a request from another origin (OPTIONS)", res.status)
	}
	if prob != nil {
		r.undecided(p, *prob, actor)
		return false, false
	}
	return res.status >= 200 && res.status < 300 && opensTo(res.header, origin) &&
		(simple || lists(res.header, "Access-Control-Allow-Methods", p.method, func(a, b string) bool { return a == b })) &&
		!slices.ContainsFunc(headers, func(h string) bool {
			return !lists(res.header, "Access-Control-Allow-Headers", h, strings.EqualFold)
		}), true
}

// untestedOptions reports whether an OPTIONS request to this address may reach a route that
// was left out or has no rule.
func (r *runner) untestedOptions(p pattern, host, path string) bool {
	return r.untested(p.withMethod(http.MethodOptions), host, path)
}

// untested is the same for the method of p.
func (r *runner) untested(p pattern, host, path string) bool {
	whole := slices.ContainsFunc(r.spec.Routes, func(s string) bool {
		q, err := parsePattern(s)
		return err == nil && q == p.withMethod("")
	})
	return slices.ContainsFunc(r.spec.Routes, func(s string) bool {
		q, err := parsePattern(s)
		return err == nil && (q.method == p.method || q.method == "" && !whole) && q.serves(host, path) && !r.hasRule(q)
	})
}

func (r *runner) hasRule(p pattern) bool {
	for key, rule := range r.spec.Rules {
		if q, err := parsePattern(key); err == nil && len(rule.Grants) > 0 && (q == p || p.method == "" && q.withMethod("") == p) {
			return true
		}
	}
	return false
}

// writeAsOrigin sends a write that no form can send from another origin, if the application
// tells a browser that it may. attackCrossSite tries the others.
func (r *runner) writeAsOrigin(pl plan, v success) {
	p, q := pl.pattern, pl.request
	if q.sentUnasked(p) {
		r.report.corsSimple = true
		return
	}
	created, prob := r.create(pl, v.cell.name, v.cell.owner, newMarker())
	if prob != nil {
		r.undecided(p, *prob, v.cell.name)
		return
	}
	params, missing := pl.resolve(created)
	if missing != "" {
		return // reported already
	}
	asked := false
	for _, origin := range foreignOrigins(r.spec.Target.origin(p)) {
		allowed, ok := r.preflight(pl, q, params, origin, v.cell.name)
		if !ok {
			return
		}
		if !allowed {
			continue
		}
		asked = true
		c := v.cell
		c.allowed, c.forged = false, &forged{origin: origin, fetch: "cross-site", cors: true}
		if !r.judgeForged(pl, c, r.attempt(pl, c), v.out) {
			return
		}
	}
	if !asked {
		r.report.hold(p.String(), false)
		if p.method != http.MethodPost {
			note(&r.report.preflight, p.String())
		}
	}
}

// sayWhoSends adds to the findings about CORS when a browser sends the login at all. That
// depends on the session cookie, which is known only in the end.
func (r *runner) sayWhoSends() {
	seen, strict, none := false, true, false
	for _, c := range r.answers.cookies {
		if len(r.answers.session[c.name]) > 0 {
			seen, strict, none = true, strict && c.sameSite, none || c.none
		}
	}
	const page = "from a page of the same site, such as another subdomain"
	text := "A browser sends a login cookie with SameSite=Lax or Strict only " + page
	switch {
	case none:
		text = "The session cookie has SameSite=None, so a browser sends it from any website, unless it blocks third-party cookies"
	case seen && strict:
		text = "The session cookie has SameSite, so a browser sends it only " + page + ". An attacker needs one that is allowed too"
	case seen:
		// Chromium takes Lax, Firefox does not: https://www.chromium.org/updates/same-site/faq/,
		// https://bugzilla.mozilla.org/show_bug.cgi?id=1617609
		text = "The session cookie has no SameSite. Some browsers then send it only " + page + ". Others send it from any website, unless they block third-party cookies"
	}
	for _, f := range r.report.findings {
		if f.id == foreignRead || f.id == foreignWrite {
			f.evidence += ". " + text
		}
	}
}
