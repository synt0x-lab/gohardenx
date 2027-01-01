package attack

import (
	"cmp"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Attacks on the login form.

// sentBy returns the cookies that a browser with this session sends.
func sentBy(s session) credentials {
	req, err := http.NewRequest(http.MethodGet, "http://localhost/", nil)
	if err != nil || s.auth != nil && s.auth(req) != nil {
		return credentials{}
	}
	addPageCookies(req, s.cookies)
	out := credentials{header: http.Header{}}
	if c := req.Header.Values("Cookie"); len(c) > 0 {
		out.header["Cookie"] = c
	}
	return out
}

// keeping returns the session with the cookies of an answer.
func (s session) keeping(res exchange) session {
	s.cookies = append(slices.Clone(s.cookies), cookiesOf(res)...)
	return s
}

func cookiesOf(res exchange) []*http.Cookie { return (&http.Response{Header: res.header}).Cookies() }

// openAddress opens an address without placeholders. If ok is false, Routes has no page there.
func (r *runner) openAddress(s session, host string, to *url.URL) (out exchange, ok bool, prob *problem) {
	at := slices.IndexFunc(r.spec.Routes, func(s string) bool {
		p, err := parsePattern(s)
		return err == nil && !p.fallback && (p.method == "" || p.method == http.MethodGet) && p.serves(host, to.Path)
	})
	if at < 0 {
		return out, false, nil
	}
	p, _ := parsePattern(r.spec.Routes[at])
	p.method, p.path = http.MethodGet, to.EscapedPath()
	request := r.requestFor(p).withoutBody() // it may need a header
	request.Query = maps.Clone(request.Query)
	if request.Query == nil {
		request.Query = map[string]string{}
	}
	for name, v := range to.Query() {
		if !keyInText.MatchString(v[0]) {
			request.Query[name] = v[0]
		}
	}
	out, prob = r.send(s, p, request.Params, request, "")
	return out, prob == nil, prob
}

// follow opens the page that a redirect leads to, if it is one of the application.
func (r *runner) follow(p pattern, s session, res exchange) (exchange, bool, *problem) {
	_, host := r.spec.Target.origin(p)
	to, err := url.Parse(res.header.Get("Location"))
	if err != nil || !leads(res) || to.Host != "" && !strings.EqualFold(to.Host, host) {
		return exchange{}, false, nil
	}
	return r.openAddress(s, host, (&url.URL{Path: p.path}).ResolveReference(to))
}

// known before the login: the value of a cookie.
type planted struct {
	what     string // in the report
	browser  session
	other    *Actor // whose session it is, if it is one
	invented bool
}

// signedIn is what became of one login with a cookie from before.
type signedIn struct {
	kept   []string // the cookies that sign in with their old value
	status int
	before map[string]string // the cookies from before the login
	jar    session           // what the browser has after the login
	stays  bool              // the browser is still signed in as the other actor
	set    []seenCookie      // by the answer to the login
	nobody bool              // the login was refused, and nobody is signed in
}

// attackSignIn looks whether a login keeps a session ID that somebody else may know. The first try is
// also the control: it shows that the request signs in at all, and which cookies it gives.
func (r *runner) attackSignIn(s Session, a *Actor) {
	p, err := parsePattern(s.SignIn)
	if err != nil || !r.watched(p) {
		return
	}
	fail := func(prob *problem) { r.undecided(p, *prob, a.Name) }
	pl, params, prob := r.withoutObject(p, "the login")
	if prob != nil {
		fail(prob)
		return
	}
	own, prob := r.enter(a, a.Name)
	if prob != nil {
		fail(prob)
		return
	}
	first := planted{what: "that the application gave before the login", browser: r.visitor(p, params, a)}
	got, prob := r.signInWith(pl, params, a, first, true)
	r.seeCookies(a, got)
	found := keeping{}
	switch {
	case len(got.kept) > 0:
		found.add(first, got)
	case prob != nil && prob.title == noLogin && len(own.creds.cookies()) == 0 && got.status < 300:
		note(&r.report.noCookie, p.String()+" as "+a.Name) // the answer may hold a token
		return
	case prob != nil:
		fail(prob)
		return
	}

	jar := sentBy(got.jar).cookies()
	names := r.sessionCookies(a, own.creds, jar)
	invented := http.Header{}
	for _, name := range names {
		value := cmp.Or(jar[name], own.creds.cookies()[name])
		invented.Add("Cookie", name+"="+inventID(value, own.creds.cookies()[name]))
	}
	tries := []planted{{what: "that was invented", browser: session{auth: credentials{header: invented}.auth}, invented: true}}
	needs := r.enough(a, sentBy(got.jar))
	if !hasAll(got.before, needs) { // then the first try has planted nothing
		if s, ok := r.stroller(p, first.browser, needs); ok {
			tries = append(tries, planted{what: first.what, browser: s})
		} else {
			note(&r.report.noVisitor, p.String())
		}
	}
	if other := r.strangeSession(a, names); other != nil {
		tries = append(tries, *other)
	} else {
		note(&r.report.otherSession, p.String()+": no other user among Actors has such a cookie, and gets a new one with each Login")
	}
	var why *problem
	for _, one := range tries {
		got, prob := r.signInWith(pl, params, a, one, false)
		switch {
		case len(got.kept) > 0:
			found.add(one, got)
		case got.stays:
			note(&r.report.otherSession, p.String()+": the application signed nobody in then, and "+one.other.Name+" stayed signed in")
		case got.nobody && r.stillSignsIn(p, pl, params, a):
			note(&r.report.refusesInvented, p.String())
		case prob != nil && why == nil:
			why = prob
		}
	}
	switch {
	case len(found.by) > 0:
		r.keeps(p, a, found)
	case why != nil:
		fail(why)
	default:
		r.report.hold(p.String(), false)
	}
}

// keeping is every kind of value that a login kept. The others are tried after the first one too, because
// that may be accepted already.
type keeping struct {
	by  []planted
	got signedIn // the first
}

func (k *keeping) add(by planted, got signedIn) {
	if k.by = append(k.by, by); len(k.by) == 1 {
		k.got = got
	}
}

// stillSignsIn makes sure that the login works without a cookie that was invented. Otherwise a lock or a
// limit that began in the meantime would look as if the application had refused that cookie.
func (r *runner) stillSignsIn(p pattern, pl plan, params Params, a *Actor) bool {
	got, prob := r.signInWith(pl, params, a, planted{what: "that the application gave before the login", browser: r.visitor(p, params, a)}, true)
	return prob == nil && len(got.kept) == 0
}

// seeCookies remembers the session cookies that a login gave, to look at their flags.
func (r *runner) seeCookies(a *Actor, got signedIn) {
	for _, c := range got.set {
		if slices.Contains(r.answers.session[c.name], a.Name) {
			r.answers.cookies = append(r.answers.cookies, c)
		}
	}
}

// keeps reports the finding.
func (r *runner) keeps(p pattern, a *Actor, found keeping) {
	f, got := proven(keptSession, p.String()), found.got
	var whose []string
	for _, by := range found.by {
		note(&whose, by.what)
		if by.other != nil {
			f.what = append(f.what, "a value of a session of another user")
		} else {
			note(&f.what, "a value "+by.what)
		}
	}
	names, check := "the cookie "+strings.Join(got.kept, " and "), r.loginOf(a).String()
	f.advised, f.evidence = true, fmt.Sprintf("the login was answered with %d, and %s then shows the text in Sees to %s alone, with a value %s; "+
		"create a new session after the password was checked, and end the old one", got.status, check, names, strings.Join(whose, " or "))
	f.repeat = p.String() + " as " + a.Name + ", with " + names + " set before, then " + check + " with nothing but that value (credentials omitted)"
	r.report.add(f, a.Name, "", got.status)
}

// visitor returns a browser that has opened the pages before a login, with the cookies that it got there.
func (r *runner) visitor(p pattern, params Params, a *Actor) session {
	var s session
	res, prob := r.openLogin(s, r.loginOf(a))
	if prob != nil {
		return s // the login shows the same problem
	}
	s = s.keeping(res)
	if page, ok, _ := r.follow(r.loginOf(a), s, res); ok {
		s = s.keeping(page)
	}
	_, host := r.spec.Target.origin(p)
	if form, err := url.Parse(p.fill(params)); err == nil {
		if page, ok, _ := r.openAddress(s, host, form); ok {
			s = s.keeping(page)
		}
	}
	return s
}

// stroller opens the other GET routes in the same browser, until it has all these cookies. An application
// may give a session on its home page only. What LeftOut has is not opened.
func (r *runner) stroller(login pattern, s session, names []string) (session, bool) {
	leftOut := map[pattern]bool{}
	for _, l := range r.spec.LeftOut {
		for _, route := range l.Routes {
			if p, err := parsePattern(route); err == nil {
				leftOut[p] = true
			}
		}
	}
	for _, route := range r.spec.Routes {
		p, err := parsePattern(route)
		if err != nil || leftOut[p] || p.method != "" && p.method != http.MethodGet {
			continue
		}
		p.method = http.MethodGet
		_, host := r.spec.Target.origin(p)
		if _, own := r.spec.Target.origin(login); host != own {
			continue
		}
		request := r.requestFor(p).withoutBody()
		if !hasAll(request.Params, p.placeholders()) {
			continue
		}
		res, prob := r.send(s, p, request.Params, request, "")
		if prob != nil {
			continue // the attacks on that route say so
		}
		if s = s.keeping(res); hasAll(sentBy(s).cookies(), names) {
			return s, true
		}
	}
	return s, false
}

func hasAll(cookies map[string]string, names []string) bool {
	return !slices.ContainsFunc(names, func(name string) bool { return cookies[name] == "" })
}

const noLogin = "the login did not work"

// signInWith sends the login in a browser that has some cookies already. Then it opens LoginCheck
// with nothing but these: if they sign in now, somebody who knew them is signed in too. With pages, those
// from the page with the CSRF token count as well.
func (r *runner) signInWith(pl plan, params Params, a *Actor, by planted, pages bool) (out signedIn, prob *problem) {
	fail := func(title, reason string, status int) (signedIn, *problem) {
		return out, &problem{title: title, reason: reason, status: status}
	}
	p, check := pl.pattern, r.loginOf(a).String()
	stays := func(s session) bool {
		if by.other == nil {
			return false
		}
		res, prob := r.idle(session{actor: a, auth: s.auth, cookies: s.cookies})
		return prob == nil && res.contains(by.other.Sees)
	}
	ready, request, prob := r.withToken(pl, cell{name: Anonymous}, by.browser)
	if prob != nil {
		out.stays = stays(by.browser) // who is signed in may not get the form
		out.nobody = by.invented && mayRefuse(prob.status)
		return out, prob
	}
	before := sentBy(by.browser)
	if pages {
		before = sentBy(ready)
	}
	out.before = before.cookies()
	alone := session{actor: a, auth: before.auth}
	some := len(before.parts()) > 0
	broke := false // LoginCheck fails with an invented value, as it may with every unknown one
	if some {
		in, status, prob := r.lives(alone)
		if broke = by.invented && prob != nil && prob.status == http.StatusInternalServerError; prob != nil && !broke {
			return out, prob
		}
		if in {
			return fail("a cookie from before the login signs "+a.Name+" in already", check+" shows the text in Sees to a value "+by.what+", so the login would prove nothing", status)
		}
	}
	var res exchange
	out.jar = session{actor: a, auth: by.browser.auth, cookies: ready.cookies}
	r.asAttack(p.String(), func() { res, prob = r.send(ready, p, params, request, newMarker()) })
	if out.status = res.status; prob != nil {
		return out, prob
	}
	out.jar = out.jar.keeping(res)
	out.set = cookiesSetBy(p.String(), res)
	errored := cannotJudge(res.status)
	if errored && (!by.invented || !mayRefuse(res.status)) {
		return fail("the login ended in an error", "a server error, a timeout or a rate limit; if it is a rate limit, raise it in the test", res.status)
	}
	var unknown *problem
	if some {
		var in, away bool
		var seen outcome
		r.asAttack(p.String(), func() {
			if seen, in, prob = r.askLogin(alone); prob == nil && !in {
				away = r.turnsAway(seen, a.Name) || by.other != nil && seen.contains(by.other.Sees)
			}
		})
		if broke && prob != nil && prob.status == http.StatusInternalServerError {
			away, prob = true, nil // as before the login
		}
		if prob != nil {
			return out, prob
		}
		if in {
			out.kept = r.enough(a, before)
			return out, nil
		}
		if !away {
			unknown = &problem{title: "cannot tell whether a cookie from before the login signs in", status: seen.status,
				reason: "LoginCheck answered it without an error and without the text in Sees, and not as it answers a visitor; if this page turns somebody away, name it in Spec.Refusals"}
		}
	}
	in, _, prob := r.lives(out.jar)
	if broke && prob != nil && prob.status == http.StatusInternalServerError {
		prob = nil // the browser still has the invented value
	}
	switch {
	case prob != nil:
		return out, prob
	case in:
		return out, unknown
	case stays(out.jar):
		out.stays = true
		return out, nil
	}
	out.nobody = by.invented && unknown == nil && mayRefuse(res.status)
	if errored {
		return fail("the login ended in an error", "a server error. The login worked without a cookie from before, and not with one that has a value "+by.what, res.status)
	}
	reason := "SignIn must sign in as " + a.Name + ". "
	switch {
	case res.status >= 400:
		reason += "The Body in Requests needs the right name and password, and perhaps a Token"
	case isRedirect(res.status):
		reason += "The answer was a redirect, and may lead back to the form, for example because a CSRF token is missing: set Request.Token"
	default:
		reason += "The answer was no error, but " + check + " does not show the text in Sees with its cookies"
	}
	if !pages {
		reason += ". It worked without a cookie from before, and not with one that has a value " + by.what
	}
	return fail(noLogin, reason+". If the login has a second step, name an Actor who has only done the first one, or leave SignIn empty", res.status)
}

// mayRefuse reports statuses with which an application may refuse a cookie that it does not know. Many answer
// with 500 then, because they cannot read it. A rate limit or a timeout says nothing.
func mayRefuse(status int) bool {
	return status == http.StatusInternalServerError || status >= 200 && !cannotJudge(status)
}

// enough returns the names of the cookies that sign in alone, or of all if only several do together.
func (r *runner) enough(a *Actor, c credentials) []string {
	names := sortedKeys(c.cookies())
	var out []string
	for _, name := range names {
		one := c.only(func(part credential) bool { return part.name == name })
		if in, _, prob := r.lives(session{actor: a, auth: one.auth}); prob == nil && in {
			out = append(out, name)
		}
	}
	if len(out) == 0 {
		return names
	}
	return out
}

// cookies returns the values by name.
func (c credentials) cookies() map[string]string {
	out := map[string]string{}
	for part, value := range c.parts() {
		if part.in == "cookie" {
			out[part.name], _, _ = strings.Cut(value, "\n")
		}
	}
	return out
}

// sessionCookies names the cookies that belong to the login: those that are known to, or else all that
// the actor has, or else what the login form gave. A cookie against CSRF is not among them if it can be told
// apart, because the form does not work with an invented one.
func (r *runner) sessionCookies(a *Actor, own credentials, jar map[string]string) []string {
	var known []string
	for _, name := range sortedKeys(r.answers.session) {
		if slices.Contains(r.answers.session[name], a.Name) {
			known = append(known, name)
		}
	}
	for _, names := range [][]string{known, sortedKeys(own.cookies())} {
		if slices.ContainsFunc(names, func(name string) bool { return jar[name] != "" }) {
			return names
		}
	}
	return sortedKeys(jar)
}

// strangeSession signs another user in, whose session is then in the browser. Nobody else uses
// that login: the application may end it. So a Login that always returns the same one is not used.
func (r *runner) strangeSession(a *Actor, names []string) *planted {
	for i := range r.spec.Actors {
		other := &r.spec.Actors[i]
		mine := r.known[other.Name].cookies()
		if other.user() == a.user() || slices.ContainsFunc(names, func(name string) bool { return mine[name] == "" }) {
			continue
		}
		n, prob := r.enter(other, other.Name)
		if prob != nil {
			continue
		}
		if same, prob := r.same(n, r.known[other.Name]); prob != nil || same {
			continue
		}
		only := n.creds.only(func(c credential) bool { return c.in == "cookie" && slices.Contains(names, c.name) })
		if in, _, prob := r.lives(session{actor: other, auth: only.auth}); prob != nil || !in {
			continue
		}
		return &planted{what: "of a session of " + other.Name, browser: session{auth: only.auth}, other: other}
	}
	return nil
}

const (
	tenDigits    = "0123456789"
	smallLetters = "abcdefghijklmnopqrstuvwxyz"
)

// inventLike returns a text of the same length and form: a digit stays a digit, and a letter a letter of the
// same case. What keep names stays, and so does every other character. If mayBe is not nil, it says whether a
// character may take the place of another one.
func inventLike(s string, hex bool, keep func(i int) bool, mayBe func(i int, c rune) bool) string {
	letters := smallLetters
	if hex {
		letters = smallLetters[:6]
	}
	random := make([]byte, len(s))
	_, _ = rand.Read(random) // never fails since Go 1.24
	out := []byte(s)
	for i, c := range out {
		from := ""
		switch {
		case keep(i):
		case c >= '0' && c <= '9':
			from = tenDigits
		case c >= 'a' && c <= 'z':
			from = letters
		case c >= 'A' && c <= 'Z':
			from = strings.ToUpper(letters)
		}
		if mayBe != nil {
			from = strings.Map(func(c rune) rune {
				if mayBe(i, c) {
					return c
				}
				return -1
			}, from)
		}
		if from != "" {
			out[i] = from[int(random[i])%len(from)]
		}
	}
	return string(out)
}

var hexOnly = regexp.MustCompile(`^(?:[^g-zG-Z%]|%[0-9A-Fa-f]{2})*$`)

// The characters of base64 and base64url in their order, without the last two.
const base64Order = "ABCDEFGHIJKLMNOPQRSTUVWXYZ" + smallLetters + tenDigits

// strictForm says which characters may take the place of those in value, so that a strict decoder accepts an invented
// value if it accepts the real one. The last character of base64 often has 2 or 4 bits that belong to no byte, and
// a strict decoder wants them to be 0. How many there are is not known, because a fixed part may stand before
// the base64. So what is 0 there stays 0, at the end of each piece. Base32, such as from rand.Text, has no 0, 1, 8 and 9.
func strictForm(value string) func(i int, c rune) bool {
	base32 := !strings.ContainsAny(value, "0189")
	return func(i int, c rune) bool {
		if base32 && strings.ContainsRune("0189", c) {
			return false
		}
		if i+1 < len(value) && strings.IndexByte(base64Order+"+/-_", value[i+1]) >= 0 {
			return true
		}
		was, is := strings.IndexByte(base64Order, value[i]), strings.IndexRune(base64Order, c)
		return (was%4 != 0 || is%4 == 0) && (was%16 != 0 || is%16 == 0)
	}
}

// inventID returns a session ID that the application never gave. What another one begins with too may be
// a fixed part, such as a version. A strict decoder of base64 or base32 accepts it if it accepts the real one. A
// signature or a checksum cannot be invented: the application refuses the value because of it.
func inventID(value, another string) string {
	fixed := 0
	for fixed < len(value) && fixed < len(another) && value[fixed] == another[fixed] {
		fixed++
	}
	if len(value)-fixed < 8 {
		fixed = 0
	}
	escaped := percent.FindAllStringIndex(value, -1)
	keep := func(i int) bool {
		return i < fixed || slices.ContainsFunc(escaped, func(at []int) bool { return i >= at[0] && i < at[1] })
	}
	form := strictForm(value)
	if len(value) < 8 {
		form = nil // the users may have every value of the strict form
	}
	for range 100 {
		if out := inventLike(value, hexOnly.MatchString(value), keep, form); out != value {
			return out
		}
	}
	return newMarker() // it has no letter and no digit
}

// accountForms returns the routes with AccountIn. Those with a password come last, because they may
// lock the account.
func (s Spec) accountForms() []pattern {
	var out, last []pattern
	for _, key := range sortedKeys(s.Requests) {
		q := s.Requests[key]
		p, err := parsePattern(key)
		switch {
		case err != nil || q.AccountIn == "":
		case q.PasswordIn == "":
			out = append(out, p)
		default:
			last = append(last, p)
		}
	}
	return append(out, last...)
}

// invalidAccount says what is wrong with AccountIn and PasswordIn, or nothing.
func (r *runner) invalidAccount(key string) string {
	q := r.spec.Requests[key]
	p, err := parsePattern(key)
	switch {
	case q.AccountIn == "" && q.PasswordIn == "" || err != nil || q.Body.err != nil:
		return ""
	case q.AccountIn == "":
		return "PasswordIn needs AccountIn"
	case q.AccountIn == q.PasswordIn:
		return "AccountIn and PasswordIn are the same field"
	case p.method == "" || !p.writes():
		return "AccountIn is about the body of a request, so it belongs to a route with POST, PUT or PATCH"
	case !r.isListed(p):
		return "it has AccountIn, and Routes does not list the route"
	}
	for _, f := range []struct{ field, name string }{{"AccountIn", q.AccountIn}, {"PasswordIn", q.PasswordIn}} {
		if f.name == "" {
			continue
		}
		text, ok := q.Body.text(f.name)
		switch {
		case !ok || text == "":
			return f.field + " names a field that is no text in the Body; it must be in a form, or at the top of a JSON object"
		case strings.Contains(text, Marker) || keyInBody.MatchString(text):
			return "the field in " + f.field + " must hold the text itself, without attack.Marker or a key in braces"
		}
	}
	name, _ := q.Body.text(q.AccountIn)
	if _, ok := r.inventAccount(name); !ok {
		return "the account in AccountIn needs a longer name, with at least three English letters or digits before the @; otherwise an invented one may exist"
	}
	return ""
}

// text returns the text in a field of a form, or at the top of a JSON object.
func (b Body) text(field string) (string, bool) {
	if b.kind() == formBody {
		form, err := url.ParseQuery(b.Data)
		return form.Get(field), err == nil && form.Has(field)
	}
	for _, f := range b.fields() {
		if f.name == field {
			var value any
			err := json.Unmarshal([]byte(b.Data[f.start:f.end]), &value)
			text, ok := value.(string)
			return text, err == nil && ok
		}
	}
	return "", false
}

// withText replaces the text in a field that is there.
func (b Body) withText(field, value string) Body {
	if b.kind() != formBody {
		return b.withTexts([]string{field}, func(int) string { return value })
	}
	pairs := strings.Split(b.Data, "&")
	for i, pair := range pairs {
		name, _, _ := strings.Cut(pair, "=")
		if plain, err := url.QueryUnescape(name); err == nil && plain == field {
			pairs[i] = name + "=" + url.QueryEscape(value)
		}
	}
	b.Data = strings.Join(pairs, "&")
	return b
}

// inventAccount returns a name that no account has, of the same length and form. The domain stays, because
// it may decide how somebody signs in. The first letters and the last one stay too if the name
// is long enough, because an answer may show them, as in "an***a@example.test".
func (r *runner) inventAccount(name string) (string, bool) {
	from, to := strings.LastIndexByte(name, '\\')+1, strings.LastIndexByte(name, '@')
	if to < from {
		to = len(name)
	}
	var at []int // what may change
	for i := from; i < to; i++ {
		if c := name[i]; c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
			at = append(at, i)
		}
	}
	switch n := len(at); {
	case n < 3:
		return "", false
	case n >= 7:
		at = at[2 : n-1]
	case n > 3:
		at = at[1:]
	}
	for range 100 {
		out := inventLike(name, false, func(i int) bool { return !slices.Contains(at, i) }, nil)
		if !strings.EqualFold(out, name) && !slices.ContainsFunc(r.spec.Actors, func(a Actor) bool {
			return slices.ContainsFunc([]string{a.Name, a.user(), a.Sees}, func(s string) bool {
				return strings.EqualFold(s, out) || strings.EqualFold(s, out[from:to])
			})
		}) {
			return out, true
		}
	}
	return "", false
}

// wrongPassword has the form of the right one, so that no rule for passwords refuses it earlier.
func wrongPassword(right string) string {
	for range 100 {
		if out := inventLike(right, false, func(int) bool { return false }, nil); out != right {
			return out
		}
	}
	return right + "x"
}

// accountAnswer is the answer to a form, with the page that a redirect leads to: many applications show
// the message only there.
type accountAnswer struct {
	exchange
	page   exchange
	opened bool
}

// askAccount sends the form as a visitor.
func (r *runner) askAccount(pl plan, params Params, account, password string, attack bool) (out accountAnswer, prob *problem) {
	pl.request.Body = pl.request.Body.withText(pl.request.AccountIn, account)
	if pl.request.PasswordIn != "" {
		pl.request.Body = pl.request.Body.withText(pl.request.PasswordIn, password)
	}
	s, request, prob := r.withToken(pl, cell{name: Anonymous}, session{})
	if prob != nil {
		return out, prob
	}
	send := func() { out.exchange, prob = r.send(s, pl.pattern, params, request, newMarker()) }
	if attack {
		r.asAttack(pl.pattern.String(), send)
	} else {
		send()
	}
	if prob != nil {
		return out, prob
	}
	if out.status != http.StatusTooManyRequests && cannotJudge(out.status) {
		return out, &problem{title: "the form ended in an error", reason: "a server error or a timeout does not say what the application tells about an account", status: out.status}
	}
	out.page, out.opened, prob = r.follow(pl.pattern, session{cookies: s.cookies}.keeping(out.exchange), out.exchange)
	return out, prob
}

// escapedInText is how JSON and scripts write a character.
var escapedInText = regexp.MustCompile(`\\(?:u[0-9A-Fa-f]{4}|x[0-9A-Fa-f]{2}|[/\\])`)

// facet is one part of the answers in which a difference counts.
type facet struct {
	name string
	of   func(accountAnswer) []string
}

// facets returns the parts to compare. Both names are taken out of all answers, however they are written:
// that the application shows what was typed tells nothing.
func facets(names ...string) []facet {
	var words []string
	for _, name := range names {
		local, _, _ := strings.Cut(name[strings.LastIndexByte(name, '\\')+1:], "@")
		for _, w := range []string{name, strings.ReplaceAll(name, " ", "+"), local} {
			words = append(words, regexp.QuoteMeta(w))
		}
	}
	slices.SortStableFunc(words, func(a, b string) int { return len(b) - len(a) })
	name := regexp.MustCompile(`(?i:` + strings.Join(words, "|") + `)`)
	split := func(s string) []string {
		for range 3 { // an address in an address is escaped twice
			s = decode(s)
		}
		s = escapedInText.ReplaceAllStringFunc(s, func(x string) string {
			if len(x) == 2 {
				return x[1:]
			}
			n, _ := strconv.ParseUint(x[2:], 16, 16)
			return string(rune(n))
		})
		return piece.FindAllString(name.ReplaceAllString(s, "_id_"), -1)
	}
	status := func(e exchange) string { return cmp.Or(http.StatusText(e.status), strconv.Itoa(e.status)) }
	return []facet{
		{"the status", func(a accountAnswer) []string { return []string{status(a.exchange)} }},
		{"the redirect", func(a accountAnswer) []string { return split(a.header.Get("Location")) }},
		{"the names of the cookies", func(a accountAnswer) []string {
			var out []string
			for _, c := range cookiesOf(a.exchange) {
				note(&out, c.Name)
			}
			slices.Sort(out)
			return out
		}},
		{"the body", func(a accountAnswer) []string { return split(a.body) }},
		{"the page after the redirect", func(a accountAnswer) []string {
			if !a.opened {
				return nil
			}
			return slices.Concat([]string{status(a.page)}, split(a.page.header.Get("Location")), []string{"\n"}, split(a.page.body))
		}},
	}
}

// difference is what the answers to two requests that were repeated in turn tell apart.
type difference struct {
	comparison
	// since is the round from which one side changed, if both were the same before. It is 0 if they
	// differed from the beginning.
	since  int
	second bool // it was the second side
	first  bool // only the first answers differ, so it is unclear
}

// differsInTurn looks for a difference that does not come from chance or from a clock. Other than compare, it also
// finds one that begins later, such as an account that is locked after some tries.
func differsInTurn(a, b [][]string) difference {
	lengths := func(group [][]string) []string {
		out := make([]string, len(group))
		for i, g := range group {
			out[i] = strconv.Itoa(len(g))
		}
		return out
	}
	la, lb := lengths(a), lengths(b)
	if d := placeInTurn(la, lb); d.comparison != alike {
		return d
	}
	if change(la) == 0 { // and so has the other side
		result := difference{comparison: alike}
		for i := range a[0] {
			switch d := placeInTurn(column(a, i), column(b, i)); {
			case d.comparison == different:
				return d
			case d.first && (result.comparison != alike || strings.ContainsAny(a[0][i]+b[0][i], tenDigits)):
				// It may be a clock that has moved between the two.
			case d.comparison == unclear:
				result = d
			}
		}
		return result
	}
	// Both sides have pages of several lengths. Those of one length are compared.
	compared, sure, before := false, true, len(a)-sameAtTheEnd(a, b)
	for _, n := range slices.Compact(slices.Sorted(slices.Values(la))) {
		same := func(group [][]string) [][]string {
			return slices.DeleteFunc(slices.Clone(group), func(g []string) bool { return strconv.Itoa(len(g)) != n })
		}
		x, y := same(a), same(b)
		if len(y) == 0 {
			continue
		}
		switch c := compare(x, y); {
		case c == different && min(len(x), len(y)) >= surely/3 && neverInOther(x, y, a[:before], b[:before]):
			return difference{comparison: different}
		case c == alike:
			compared = true
		default:
			sure = false
		}
	}
	if compared && sure {
		return difference{comparison: alike}
	}
	return difference{comparison: unclear}
}

// sameAtTheEnd counts the last rounds in which everybody got one and the same page, as if both accounts were
// locked. What that page says is no reason to doubt a difference before it. Fewer than three may be chance.
func sameAtTheEnd(a, b [][]string) int {
	n, last := 0, a[len(a)-1]
	for n < len(a) && slices.Equal(a[len(a)-1-n], last) && slices.Equal(b[len(b)-1-n], last) {
		n++
	}
	if n < 3 {
		return 0
	}
	return n
}

// neverInOther makes sure of a difference between a few answers of one length, x of a and y of b. By chance, all
// of x can have one text and all of y another one. Then the answers of other lengths have both. So at one place
// that differs, both texts must be missing on the whole other side, or be there less often in every answer, for
// example because a menu has the word too.
func neverInOther(x, y, a, b [][]string) bool {
	missing := func(text string, from, other [][]string, has func(s, text string) bool) bool {
		count := func(g []string) (n int) {
			for _, s := range g {
				if has(s, text) {
					n++
				}
			}
			return n
		}
		least, most := math.MaxInt, 0
		for _, g := range from {
			least = min(least, count(g))
		}
		for _, g := range other {
			most = max(most, count(g))
		}
		return least > most
	}
	// The end of a text is written backwards.
	endsWith := func(s, end string) bool { return strings.HasSuffix(s, backwards(end)) }
	for i := range x[0] {
		if comparePiece(x, y, i) != different {
			continue
		}
		if !varies(x, i) {
			same := func(s, text string) bool { return s == text }
			if missing(x[0][i], x, b, same) && missing(y[0][i], y, a, same) {
				return true
			}
			continue
		}
		px, py := commonPrefix(x, i, false), commonPrefix(y, i, false)
		if !strings.HasPrefix(px, py) && !strings.HasPrefix(py, px) && missing(px, x, b, strings.HasPrefix) && missing(py, y, a, strings.HasPrefix) {
			return true
		}
		ex, ey := fromSeparator(commonPrefix(x, i, true)), fromSeparator(commonPrefix(y, i, true))
		if ex != ey && (ex == "" || missing(ex, x, b, endsWith)) && (ey == "" || missing(ey, y, a, endsWith)) {
			return true
		}
	}
	return false
}

func backwards(s string) string {
	b := []byte(s)
	slices.Reverse(b)
	return string(b)
}

func column(group [][]string, i int) []string {
	out := make([]string, len(group))
	for n, g := range group {
		out[n] = g[i]
	}
	return out
}

// placeInTurn compares one place in two groups of answers, in the order in which they came.
func placeInTurn(a, b []string) difference {
	stepA, stepB := change(a), change(b)
	if a[0] != b[0] && stepA == 1 && slices.Equal(a[1:], b[1:]) && max(stages(a), stages(b)) == 2 {
		// Perhaps everybody gets a captcha after the first tries, and a was asked first. If only the first
		// answer to b differs, that is no captcha: a registration creates the account that did not exist.
		return difference{comparison: unclear, first: true}
	}
	switch {
	case stepA == 0 && stepB == 0:
		if a[0] == b[0] {
			return difference{comparison: alike}
		}
		return difference{comparison: different}
	case stepA > 0 && stepB > 0:
		if comparePiece(rows(a), rows(b), 0) == different {
			return difference{comparison: different}
		}
		var apart []int // rounds
		for i := range a {
			if a[i] != b[i] {
				apart = append(apart, i)
			}
		}
		// Both change, as if both were locked. What does not depend on the account, such as a clock,
		// changes for both at the same time, and so is another one for at most one round.
		// If they change places, that is chance.
		swapped := a[0] != b[0] && a[0] == b[len(b)-1] && b[0] == a[len(a)-1]
		if n := max(stages(a), stages(b)); n > 4 || len(apart) < n || comesBack(a) || comesBack(b) || swapped {
			return difference{comparison: alike}
		}
		return difference{comparison: different, since: apart[0], second: stepB < stepA}
	}
	x, step, second := a, stepA, false
	if stepA == 0 {
		x, step, second = b, stepB, true
	}
	// A clock would have changed the other side too, since that was asked again. A text that is
	// chosen by chance comes back.
	if len(x)-step < 2 || comesBack(x) {
		return difference{comparison: unclear}
	}
	if a[0] != b[0] {
		step = 0
	}
	return difference{comparison: different, since: step, second: second}
}

// change returns the first round with another value than the first one, or 0.
func change(x []string) int {
	return max(0, slices.IndexFunc(x, func(s string) bool { return s != x[0] }))
}

// stages counts the values, one after the other.
func stages(x []string) int { return len(slices.Compact(slices.Clone(x))) }

// comesBack reports whether a value is there again after another one.
func comesBack(x []string) bool {
	runs := slices.Compact(slices.Clone(x))
	n := len(runs)
	slices.Sort(runs)
	return len(slices.Compact(runs)) < n
}

func rows(x []string) [][]string {
	out := make([][]string, len(x))
	for i, s := range x {
		out[i] = []string{s}
	}
	return out
}

// answersApart reports whether the right password was answered in another way than every wrong one. The
// first two answers of each came in turn, so that a clock is no difference. Two tokens can begin alike by
// chance, so what a text begins or ends with is compared with that of every answer in all.
func answersApart(good, wrong, all [][]string) bool {
	n, ok := sameLen(good)
	m, okWrong := sameLen(wrong)
	if !ok || !okWrong {
		return false
	}
	if n != m {
		return !slices.ContainsFunc(all, func(g []string) bool { return len(g) == n })
	}
	sameLength := slices.DeleteFunc(slices.Clone(all), func(g []string) bool { return len(g) != n })
	for i := range n {
		others := wrong
		if varies(good, i) && varies(wrong, i) {
			others = sameLength
		}
		if comparePiece(good, others, i) == different && !slices.ContainsFunc(all, func(g []string) bool {
			return len(g) == n && slices.ContainsFunc(good, func(x []string) bool { return x[i] == g[i] })
		}) {
			return true
		}
	}
	return false
}

// attackAccounts looks whether a form answers in another way for an account that exists.
func (r *runner) attackAccounts(p pattern) {
	if !r.watched(p) {
		return
	}
	fail := func(prob *problem) { r.undecided(p, *prob, Anonymous) }
	pl, params, prob := r.withoutObject(p, "the form")
	if prob != nil {
		fail(prob)
		return
	}
	q := pl.request
	account, _ := q.Body.text(q.AccountIn)
	password, _ := q.Body.text(q.PasswordIn)
	invented, _ := r.inventAccount(account) // validate made sure that there is one
	limited := &problem{title: "the form has a rate limit", status: http.StatusTooManyRequests,
		reason: "it answered 429 to both accounts, or to the right password; raise the limit in the test"}
	var good []accountAnswer
	var sides [2][]accountAnswer // of the account, and of the invented one
	for round := range surely {
		if q.PasswordIn != "" && round < 2 {
			res, prob := r.askAccount(pl, params, account, password, false)
			if prob == nil && res.status == http.StatusTooManyRequests {
				prob = limited
			}
			if prob != nil {
				fail(prob)
				return
			}
			good = append(good, res)
		}
		wrong := wrongPassword(password)
		for i := range 2 {
			side := (i + round) % 2 // in turn, so that a counter changes within both
			res, prob := r.askAccount(pl, params, [2]string{account, invented}[side], wrong, true)
			if prob != nil {
				fail(prob)
				return
			}
			sides[side] = append(sides[side], res)
		}
		if sides[0][round].status == http.StatusTooManyRequests && sides[1][round].status == http.StatusTooManyRequests {
			fail(limited)
			return
		}
	}

	split := func(f facet, answers []accountAnswer) [][]string {
		out := make([][]string, len(answers))
		for i, a := range answers {
			out[i] = f.of(a)
		}
		return out
	}
	var differs, ways []string
	var found difference
	sure, apart, onlyFirst := true, false, true
	for _, f := range facets(account, invented) {
		a, b := split(f, sides[0]), split(f, sides[1])
		switch d := differsInTurn(a, b); d.comparison {
		case different:
			if differs = append(differs, f.name); len(differs) == 1 || d.since < found.since {
				found = d
			}
			if d.since > 0 {
				ways = append(ways, f.name+", after some tries")
			} else {
				ways = append(ways, f.name)
			}
		case unclear:
			sure, onlyFirst = false, onlyFirst && d.first
		}
		if len(good) > 0 {
			apart = apart || answersApart(split(f, good), a[:len(good)], slices.Concat(a, b))
		}
	}
	first := sides[0][0]
	switch {
	case len(differs) > 0:
		f := proven(knownAccount, p.String())
		f.what = ways
		what := strings.Join(differs, ", ")
		f.advised, f.evidence = true, "the answers for the account in AccountIn and for an invented one differ in "+what+"; give the same answer to both"
		if n := found.since; n > 0 {
			who, tries := "the account that exists", "times"
			if found.second {
				who = "the invented account"
			}
			if n == 1 {
				tries = "time"
			}
			f.advised, f.evidence = false, fmt.Sprintf("after the form was sent %d %s, only the answers for %s change, in %s", n, tries, who, what)
			if q.PasswordIn != "" && !found.second {
				f.advised = true
				f.evidence += ": the application locks an account that exists, and the answer says so. Lock both, or say it only in a mail"
			}
		}
		f.evidence += ". How long the answers took was not compared"
		f.repeat = p.String() + " without a login, " + map[bool]string{true: "with a wrong password, "}[q.PasswordIn != ""] + "for this account and for one that does not exist"
		r.report.add(f, Anonymous, "", first.status)
		return
	case !sure && slices.ContainsFunc(slices.Concat(sides[0], sides[1]), func(a accountAnswer) bool { return a.status == http.StatusTooManyRequests }):
		fail(limited)
		return
	case !sure:
		reason := "a text changes in the answers for one of them, and not in those for the other. That may be chance, " +
			"or it began too late to be sure, for example because the account is locked after that many wrong passwords"
		if onlyFirst {
			reason = "only the first answers differ. After them, both accounts got the same ones, as if everybody had to solve " +
				"a captcha after the first tries; turn that off in the test, or raise its limit"
		}
		fail(&problem{title: "cannot tell whether the answers for two accounts differ", status: first.status, reason: reason})
		return
	case q.PasswordIn != "" && !apart:
		fail(&problem{title: "nothing shows that the account in AccountIn exists", status: good[0].status,
			reason: "the right password was answered like a wrong one. The Body needs the name and the password of an account that can sign in and is not locked, and perhaps a Token"})
		return
	case q.PasswordIn == "" && (first.status >= 400 || q.Shows != "" && !first.contains(q.Shows) && !first.page.contains(q.Shows)):
		fail(&problem{title: "the form was refused", status: first.status,
			reason: "the answer is an error, or lacks the text in Shows, for both accounts; the request may need a field, a header or a Token in Requests"})
		return
	}
	note(&r.report.accountAlike, p.String())
	if q.PasswordIn == "" {
		note(&r.report.accountUnsure, p.String())
	}
	if leads(first.exchange) && !first.opened {
		note(&r.report.accountPage, p.String())
	}
	r.report.hold(p.String(), false)
}
