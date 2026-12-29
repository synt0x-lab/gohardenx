package attack

import (
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// Requests from another site. The browser of a signed-in user sends them with the
// cookies of the application, and a form on any page can start them.

// forged is one way in which such a request reaches the server.
type forged struct {
	origin  string // of the page; sibling is another name in the same domain, and child one below the own
	fetch   string // Sec-Fetch-Site; empty in browsers that do not send it
	foreign bool   // with the CSRF token of the attacker
	cors    bool   // sent by a script, after the application allowed it
}

const (
	crossSite = "https://attacker.example"
	sibling   = "sibling"
	child     = "child"
)

func (f *forged) originFor(scheme, host string) string {
	switch f.origin {
	case child:
		return scheme + "://attacker." + host
	case sibling:
	default:
		return f.origin
	}
	if first, rest, ok := strings.Cut(host, "."); ok && strings.Contains(rest, ".") && !strings.HasPrefix(host, "[") && strings.Trim(first, "0123456789") != "" {
		host = rest
	}
	return scheme + "://attacker." + host
}

func (f *forged) text() string {
	parts := []string{"Origin: " + f.origin}
	switch f.origin {
	case sibling:
		parts[0] = "an Origin in the same domain"
	case child:
		parts[0] = "an Origin in a subdomain of the application"
	}
	if f.fetch != "" {
		parts = append(parts, "Sec-Fetch-Site: "+f.fetch)
	}
	if f.foreign {
		parts = append(parts, "the CSRF token of somebody else")
	}
	return strings.Join(parts, ", ")
}

// lookalikes returns origins that are nearly one that guard trusts. A check that compares only a part
// lets them in. None of them is trusted itself, or own, the origin of the application.
func lookalikes(trusted []string, own string) []forged {
	var out []forged
	allowed := func(origin string) bool { return origin == own || slices.Contains(trusted, origin) }
	add := func(origin, fetch string) {
		if !allowed(origin) && !slices.ContainsFunc(out, func(f forged) bool { return f.origin == origin }) {
			out = append(out, forged{origin: origin, fetch: fetch})
		}
	}
	for _, origin := range trusted {
		u, err := url.Parse(origin)
		if err != nil {
			continue
		}
		scheme, name, port := u.Scheme+"://", u.Hostname(), ""
		if u.Port() != "" {
			port = ":" + u.Port()
		}
		if a, err := netip.ParseAddr(name); err == nil {
			next := a.Next()
			if !next.IsValid() {
				next = a.Prev()
			}
			if a.Is4() {
				add(scheme+next.String()+port, "cross-site")
				add(scheme+name+".attacker.example"+port, "cross-site")
			} else {
				add(scheme+"["+next.String()+"]"+port, "cross-site")
			}
		} else {
			add((&forged{origin: sibling}).originFor(u.Scheme, u.Host), "same-site")
			add(scheme+name+".attacker.example"+port, "cross-site")
			first, _, _ := strings.Cut(name, ".")
			fetch := "cross-site"
			if strings.Count(name, ".") > 1 { // then it is another subdomain
				fetch = "same-site"
			}
			if len("attacker"+first) <= 63 { // a longer part is not a name
				add(scheme+"attacker"+name+port, fetch)
			}
		}
		if u.Scheme == "https" {
			add("http://"+u.Host, "cross-site")
			continue
		}
		// There is nothing weaker than http, but another program can have another port.
		other := func(n int) string { return scheme + strings.TrimSuffix(u.Host, port) + ":" + strconv.Itoa(n) }
		n := 8080
		for allowed(other(n)) {
			n++
		}
		add(other(n), "cross-site")
	}
	return out
}

// attackCrossSite is called for a route that writes, with the allowed actors who
// got through. The first one whose login a browser sends by itself is the victim.
func (r *runner) attackCrossSite(pl plan, got []success) {
	p := pl.pattern
	if p.method != http.MethodPost {
		if got[0].cell.name == Anonymous {
			note(&r.report.publicWrite, p.String())
		}
		return // see writeAsOrigin
	}
	var victim *success
	for i, g := range got {
		if g.cell.name == Anonymous {
			note(&r.report.publicWrite, p.String())
			return
		}
		s, prob := r.signIn(g.cell.name, false)
		if prob != nil {
			r.undecided(p, *prob, g.cell.name)
			return
		}
		if len(ambient(s)) > 0 && (victim == nil || !victim.out.evident() && g.out.evident()) {
			victim = &got[i]
		}
	}
	if victim == nil {
		note(&r.report.notAmbient, p.String())
		return
	}
	tokens := []bool{false}
	if t := pl.request.Token; t.used() && t.Header == "" {
		tokens = append(tokens, true)
	}
	scheme, host := r.spec.Target.origin(p)
	all := []forged{
		{origin: crossSite, fetch: "cross-site"},
		{origin: crossSite},
		{origin: "null"},
		{origin: sibling, fetch: "same-site"},
	}
	// For localhost, a sibling has the whole name in it, and gets past a check that compares only the end.
	// For app.example.com, it does not.
	if f := (forged{origin: child, fetch: "same-site"}); len(r.spec.Hosts) > 0 && f.originFor(scheme, host) != all[3].originFor(scheme, host) {
		all = append(all, f)
	}
	for _, f := range append(all, lookalikes(r.report.trusted(), scheme+"://"+host)...) {
		for _, foreign := range tokens {
			f.foreign = foreign
			c := victim.cell
			c.allowed, c.forged = false, &f
			if !r.judgeForged(pl, c, r.attempt(pl, c), victim.out) {
				return // one finding is enough
			}
		}
	}
}

// evident reports whether the effect of a write could be seen.
func (o outcome) evident() bool { return o.changed || o.sawText }

// judgeForged returns whether the request was refused.
func (r *runner) judgeForged(pl plan, c cell, out, legit outcome) bool {
	p := pl.pattern
	id := crossSiteWrite
	switch {
	case c.forged.cors:
		id = foreignWrite
	case c.forged.fetch == "same-site":
		id = subdomainWrite
	}
	f := proven(id, p.String())
	f.repeat = fmt.Sprintf("%s as %s, with %s (credentials omitted)", p, c.name, c.forged.text())
	with := r.withoutPort(p, c.forged.text())
	f.what = append([]string{with}, outcome{changed: out.changed}.did(p)...)
	with = ". This was with " + with
	advice := ". A SameSite cookie may keep a browser from sending this, which cannot be seen here; do not rely on it alone, and check Origin too, for example with http.CrossOriginProtection"
	if c.forged.cors {
		advice = ". The answer to OPTIONS had allowed this origin together with the login"
	}
	switch {
	case out.problem != nil:
		r.undecided(p, *out.problem, c.name)
	case out.changed:
		f.evidence = "the object was changed or gone when " + r.readerText(pl.primary) + " read it back" + with + advice
		r.report.add(f, c.name, "", out.status)
	case out.sawText:
		f.evidence = "the response contained the text in Shows, which only a successful response has" + with + advice
		r.report.add(f, c.name, "", out.status)
	case cannotJudge(out.status):
		r.undecided(p, problem{title: "a request from another site ended in an error", status: out.status,
			reason: "a server error, a timeout or a rate limit is not a refusal"}, c.name)
	case out.status < 400 && !legit.evident() && !r.isRefusal(out, c.name):
		r.undecided(p, problem{title: "cannot tell whether a request from another site took effect", status: out.status,
			reason: "it was not refused, and nothing shows whether it worked; set Request.Shows or the Read of an object, or refuse it with an error status"}, c.name)
	default:
		r.report.hold(p.String(), !legit.evident() && out.status >= 400)
		return true
	}
	return false
}

// ambient returns the credentials that a browser adds to a request by itself.
func ambient(s session) http.Header {
	out := http.Header{}
	if s.auth == nil {
		return out
	}
	req, err := http.NewRequest(http.MethodGet, "http://localhost/", nil)
	if err != nil || s.auth(req) != nil {
		return out
	}
	if c := req.Header.Values("Cookie"); len(c) > 0 {
		out["Cookie"] = slices.Clone(c)
	}
	kind, _, _ := strings.Cut(req.Header.Get("Authorization"), " ")
	if slices.Contains([]string{"basic", "digest", "negotiate", "ntlm"}, strings.ToLower(kind)) {
		out.Set("Authorization", req.Header.Get("Authorization"))
	}
	return out
}

// withHeader adds nothing but these credentials.
func withHeader(header http.Header) Auth {
	return func(req *http.Request) error {
		for k, v := range header {
			req.Header[k] = slices.Clone(v)
		}
		return nil
	}
}

// forge returns what the browser of the victim sends: no header that a form cannot
// set, no other kind of body than a form has, and no token of the victim.
func (r *runner) forge(pl plan, c cell, s session) (session, Request, *problem) {
	q := pl.request
	if q.Token.used() {
		own, _, prob := r.withToken(pl, c, s)
		if prob != nil {
			return s, q, prob
		}
		s.cookies = own.cookies
	}
	s.auth, s.forged = withHeader(ambient(s)), c.forged
	if c.forged.cors {
		return s, q, nil
	}
	simple := map[string]string{}
	for name, v := range q.Header {
		if simpleHeader(name) {
			simple[name] = v
		}
	}
	q.Header = simple
	kind, _, _ := strings.Cut(q.Body.ContentType, ";")
	if kind = strings.ToLower(strings.TrimSpace(kind)); kind != "" && kind != formType && kind != "multipart/form-data" {
		q.Body.ContentType = "text/plain"
	}
	if c.forged.foreign {
		token, ok := r.tokenOfAttacker(pl, c.name)
		if !ok {
			note(&r.report.noForeignToken, pl.pattern.String())
		} else {
			q.Body = q.Token.inBody(q.Body, token)
		}
	}
	return s, q, nil
}

// tokenOfAttacker gets the token of another user, or that of a visitor.
func (r *runner) tokenOfAttacker(pl plan, victim string) (string, bool) {
	names := []string{}
	for _, a := range r.spec.Actors {
		if a.user() != r.userOf(victim) {
			names = append(names, a.Name)
		}
	}
	for _, name := range append(names, Anonymous) {
		if pl.request.Token.tokenPage(name) == "" {
			continue
		}
		s, prob := r.signIn(name, false)
		if prob != nil {
			continue
		}
		if with, _, prob := r.withToken(pl, cell{name: name}, s); prob == nil && with.token != "" {
			return with.token, true
		}
	}
	return "", false
}
