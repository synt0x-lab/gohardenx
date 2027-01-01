package attack

import (
	"mime"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Values of NotChecked.Check for whole groups of checks. The name of a single header
// is one too.
const (
	Headers = "headers"
	Cookies = "cookies"
	NoStore = "no-store"
)

// GroupMembers is a value of NotChecked.Check: each group needs two users who can own the same kind of object.
const GroupMembers = "GroupMembers"

// headerCheck is a header that every answer of a kind must have.
type headerCheck struct {
	name, id, evidence string
	html               bool // only for HTML
	good               func(policies) bool
}

var headerChecks = []headerCheck{
	{"X-Content-Type-Options", noSniff,
		"without it, a browser may guess another type for the body, such as a script", false,
		func(p policies) bool {
			return strings.EqualFold(strings.TrimSpace(p.header.Get("X-Content-Type-Options")), "nosniff")
		}},
	// A browser ignores frame-ancestors in a meta element.
	{"X-Frame-Options", framing,
		"it has neither frame-ancestors in Content-Security-Policy nor X-Frame-Options with DENY or SAMEORIGIN", true,
		func(p policies) bool { return notFramed(p.header) }},
	{"Content-Security-Policy", scriptPolicy,
		"it has neither script-src nor default-src, so nothing limits an injected script", true,
		func(p policies) bool {
			return slices.ContainsFunc(p.each(), limitsScripts)
		}},
	{"Referrer-Policy", referrerPolicy,
		"it is missing, unknown or unsafe-url, so addresses may reach other sites", true, policies.hidesAddresses},
}

// directive returns the values of a directive in the policy that is enforced, or
// nil. Of several policies, all apply, so one is enough.
func directive(h http.Header, name string) []string {
	for _, line := range h.Values("Content-Security-Policy") {
		for policy := range strings.SplitSeq(line, ",") {
			if d := policyDirective(policy, name); d != nil {
				return d
			}
		}
	}
	return nil
}

func notFramed(h http.Header) bool {
	// A browser that knows frame-ancestors ignores the other header.
	if d := directive(h, "frame-ancestors"); d != nil {
		return !slices.ContainsFunc(d[1:], func(s string) bool { return s == "*" || s == "http:" || s == "https:" })
	}
	v := strings.ToUpper(strings.TrimSpace(h.Get("X-Frame-Options")))
	return v == "DENY" || v == "SAMEORIGIN"
}

// tally counts the answers with and without what a check wants.
type tally struct {
	good []seenAnswer
	bad  []seenAnswer
}

type seenAnswer struct {
	route  string
	status int
}

// seenCookie is a cookie that an answer set. Its value is not kept.
type seenCookie struct {
	seenAnswer
	name                       string
	httpOnly, secure, sameSite bool
	none                       bool // SameSite=None
}

type answers struct {
	checks  map[string]*tally
	cookies []seenCookie
	session map[string][]string // names of session cookies to the actors
}

func (a *answers) count(check string, good bool, route string, status int) {
	t := a.checks[check]
	if t == nil {
		t = &tally{}
		a.checks[check] = t
	}
	list, at := &t.bad, seenAnswer{route, status}
	if good {
		list = &t.good
	}
	if !slices.Contains(*list, at) {
		*list = append(*list, at)
	}
}

// storable reports whether a browser or a cache may keep an answer: statuses that
// it keeps without being told to, and answers that allow it.
func storable(status int, h http.Header) bool {
	if slices.Contains([]int{200, 203, 204, 206, 300, 301, 308, 404, 405, 410, 414, 501}, status) {
		return true
	}
	v := strings.ToLower(strings.Join(h.Values("Cache-Control"), ","))
	if strings.Contains(v, "public") || strings.Contains(v, "max-age") {
		return true
	}
	at, err := http.ParseTime(h.Get("Expires")) // "0" is no date, and means the past
	return err == nil && at.After(time.Now())
}

var anyMarker = regexp.MustCompile(`ghx[0-9a-f]{24}`)

// observe looks at every answer that the application gives. If the request was coded, storedWithCode
// looks for personal data: whoever knows the code may read the object.
func (r *runner) observe(s session, p pattern, params Params, out exchange) {
	route, a := p.String(), &r.answers
	if out.body != "" {
		kind, _, _ := mime.ParseMediaType(out.header.Get("Content-Type"))
		html := kind == "text/html" || kind == "application/xhtml+xml"
		page := policies{header: out.header}
		if kind == "text/html" {
			page = pagePolicies(out.header, out.body)
		}
		for _, c := range headerChecks {
			if html || !c.html {
				a.count(c.name, c.good(page), route, out.status)
			}
		}
		if html && page.allowsInline() && r.spec.skipReason("Content-Security-Policy") == "" {
			note(&r.report.inlineScripts, route)
		}
	}
	if s.actor != nil && !s.coded && p.method == http.MethodGet && storable(out.status, out.header) {
		body := out.body
		for _, v := range params { // the page may repeat the address
			if anyMarker.MatchString(v) || out.status >= 300 && strings.Contains(v, s.actor.Sees) {
				body = strings.ReplaceAll(body, v, "")
			}
		}
		if strings.Contains(body, s.actor.Sees) || anyMarker.MatchString(body) && !r.isPublic(p) {
			a.count(NoStore, noStore(out.header), route, out.status)
		}
	}
	a.cookies = append(a.cookies, cookiesSetBy(route, out)...)
}

// cookiesSetBy returns the cookies that an answer gives, and not those that it takes away.
func cookiesSetBy(route string, out exchange) []seenCookie {
	var all []seenCookie
	for _, c := range cookiesOf(out) {
		if c.MaxAge < 0 || c.MaxAge == 0 && !c.Expires.IsZero() && c.Expires.Before(time.Now()) || c.Value == "" {
			continue
		}
		all = append(all, seenCookie{seenAnswer{route, out.status}, c.Name, c.HttpOnly, c.Secure,
			c.SameSite == http.SameSiteLaxMode || c.SameSite == http.SameSiteStrictMode, c.SameSite == http.SameSiteNoneMode})
	}
	return all
}

// findSessionCookies sends LoginCheck without each cookie, and with nothing but
// that cookie. It belongs to the login if the actor is then no longer known, or is
// known by it alone.
func (r *runner) findSessionCookies() {
	r.answers.session = map[string][]string{}
	var brought []map[string]string // the session cookies of each actor
	for i := range r.spec.Actors {
		a := &r.spec.Actors[i]
		s, prob := r.signIn(a.Name, false)
		if prob != nil {
			continue // every attack says so
		}
		cookies := (&http.Request{Header: http.Header{"Cookie": ambient(s)["Cookie"]}}).Cookies()
		// known opens LoginCheck without some cookies, or with other credentials.
		known := func(s session, without ...*http.Cookie) (yes, sure bool) {
			for _, c := range without {
				s.cookies = append(s.cookies, &http.Cookie{Name: c.Name, MaxAge: -1})
			}
			res, prob := r.idle(s)
			return prob == nil && res.status < 400 && res.contains(a.Sees), prob == nil && !cannotJudge(res.status)
		}
		found, mine := false, map[string]string{}
		for _, c := range cookies {
			alone := s
			alone.auth = func(req *http.Request) error { req.AddCookie(c); return nil }
			with, sure := known(s, c)
			enough, _ := known(alone)
			if sure && !with || enough {
				found, mine[c.Name] = true, credentials{header: ambient(s)}.cookies()[c.Name]
				if names := r.answers.session[c.Name]; !slices.Contains(names, a.Name) {
					r.answers.session[c.Name] = append(names, a.Name)
				}
			}
		}
		if !found && len(cookies) > 0 {
			if without, sure := known(s, cookies...); sure && !without {
				note(&r.report.cookieUnknown, a.Name)
			}
		}
		brought = append(brought, mine)
	}
	r.inventSessions(brought)
	clear(r.alive)
}

// skipReason returns why a check is skipped, or "".
func (s Spec) skipReason(check string) string {
	for _, c := range s.NotChecked {
		if key := checkKey(c.Check); key == check || key == Headers && slices.ContainsFunc(headerChecks, func(h headerCheck) bool { return h.name == check }) {
			return oneLine(c.Reason)
		}
	}
	return ""
}

// checkKey returns the usual spelling of NotChecked.Check, or "".
func checkKey(key string) string {
	if key == Headers || key == Cookies || key == NoStore || key == SlowClients || key == GroupMembers {
		return key
	}
	for _, c := range headerChecks {
		if strings.EqualFold(c.name, key) {
			return c.name
		}
	}
	return ""
}

// judgeAnswers reports what observe has seen.
func (r *runner) judgeAnswers() {
	judge := func(name, id, evidence string) {
		t := r.answers.checks[name]
		if t == nil {
			t = &tally{}
		}
		if why := r.spec.skipReason(name); why != "" {
			note(&r.report.skipped, name+": "+why)
			if public := r.answers.checks[publicPages]; len(t.good) > 0 && len(t.bad) == 0 && (name != NoStore || public == nil || len(public.bad) == 0) {
				note(&r.report.skippedGood, name)
			}
			return
		}
		r.report.good[id] = t.good
		for _, b := range t.bad {
			f := proven(id, b.route)
			f.perRoute, f.evidence = true, evidence
			r.report.add(f, "", "", b.status)
		}
	}
	for _, c := range headerChecks {
		judge(c.name, c.id, c.evidence)
	}
	judge(NoStore, storedAnswer,
		"it shows the text in Sees or the marker of an object, and Cache-Control has no no-store")
	r.judgePublicPages()
}

// judgeCookies reports what is wrong with the session cookies. It comes after the attacks on logins,
// because the login form may be left out for all others.
func (r *runner) judgeCookies() {
	why := r.spec.skipReason(Cookies)
	if why != "" {
		note(&r.report.skipped, Cookies+": "+why)
	}
	flawless, seen := true, map[string]bool{}
	for _, c := range r.answers.cookies {
		if len(r.answers.session[c.name]) == 0 {
			continue
		}
		seen[c.name] = true
		check := func(ok bool, id, evidence string, how ...string) {
			if ok {
				r.report.good[id] = append(r.report.good[id], c.seenAnswer)
				return
			}
			flawless = false
			if why == "" {
				f := proven(id, c.route)
				f.perRoute, f.evidence = true, "this is the cookie "+c.name+"; "+evidence
				f.what = append([]string{"the cookie " + c.name}, how...)
				r.report.add(f, "", "", c.status)
			}
		}
		check(c.httpOnly, cookieScript, "an injected script can read it")
		if c.none {
			check(false, cookieSameSite, "it is None, so a browser sends it with requests from any site, unless it blocks third-party cookies", fromAnyway)
		} else {
			check(c.sameSite, cookieSameSite, "it is missing or unknown, so some browsers send it with requests from other sites", noSameSite)
		}
		if scheme, _ := r.spec.Target.origin(pattern{}); c.secure || scheme == "https" {
			check(c.secure, cookieSecure, "a browser also sends it without encryption")
		} else if why == "" {
			note(&r.report.notSecure, c.route)
		}
	}
	if why != "" && flawless && len(seen) > 0 {
		note(&r.report.skippedGood, Cookies)
	}
	if why == "" {
		for _, name := range sortedKeys(r.answers.session) {
			if !seen[name] {
				for _, actor := range r.answers.session[name] {
					note(&r.report.cookieUnseen, actor)
				}
			}
		}
	}
}

func (r *runner) isPublic(p pattern) bool {
	for key, rule := range r.spec.Rules {
		if q, err := parsePattern(key); err == nil && q == p {
			return r.readsForeign(rule, Anonymous)
		}
	}
	return false
}
