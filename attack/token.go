package attack

import (
	"html"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Token fetches a CSRF token and sends it with the request. Each actor uses a
// token of their own, from a page opened with the same login. Otherwise the
// defence against CSRF would refuse the attacker, and a missing check of the
// permission would stay hidden.
//
//	"POST /notes/{id}": {
//		Body:  attack.Form(url.Values{"text": {attack.Marker}}),
//		Token: attack.Token{From: "GET /notes/new", Field: "csrf_token", FromFor: map[string]string{attack.Anonymous: "GET /login"}},
//	}
//
// If a page has no token for an actor, the result is inconclusive. So it is if the
// page is the login page for an actor, or ends the login.
//
// The token must fit the login that opened the page. That is not noticed if an
// actor without permission gets a page with a token that does not fit, but with
// other content than a visitor sees, such as "no access" with the user's name above
// a login form. The defence against CSRF then refuses the attack, and a missing
// check of the permission stays hidden. Name a page in FromFor that the actor may
// open.
type Token struct {
	// From is the page with the token. Placeholders are filled with a fresh
	// object of the actor's own user, never with the one that is attacked.
	From string
	// Field is the name of the input, or of a meta element with the token in
	// content. The first one on the page counts.
	Field string
	// Header is the name of a request header. If it is empty, the token goes into
	// the form in the body, under the name in Field.
	Header string
	// FromFor replaces From for single actors, by Name or Anonymous. An empty page
	// says that the application gives this actor no token, as for an API token.
	// The actor then attacks without one, and the report lists that.
	FromFor map[string]string
}

func (t Token) used() bool {
	return t.From != "" || t.Field != "" || t.Header != "" || len(t.FromFor) > 0
}

const formType = "application/x-www-form-urlencoded"

// invalidToken checks the entry of a route before anything is sent.
func (r *runner) invalidToken(q Request) *problem {
	t := q.Token
	if !t.used() {
		return nil
	}
	fail := func(reason string) *problem { return &problem{title: "Token cannot be used", reason: reason} }
	if t.Field == "" {
		return fail("it needs a Field")
	}
	pages := []string{t.From}
	for _, name := range sortedKeys(t.FromFor) {
		if name != Anonymous && r.actor(name) == nil {
			return fail("FromFor names an unknown actor")
		}
		if t.FromFor[name] != "" {
			pages = append(pages, t.FromFor[name])
		}
	}
	for _, page := range pages {
		if p, err := parsePattern(page); err != nil || p.method != http.MethodGet {
			return fail("From and FromFor must be a route with GET, such as \"GET /notes/new\"")
		}
	}
	if t.Header != "" {
		return Request{Header: map[string]string{t.Header: ""}}.invalid()
	}
	if kind, _, _ := strings.Cut(q.Body.ContentType, ";"); kind != "" && !strings.EqualFold(strings.TrimSpace(kind), formType) {
		return fail("the body is not a simple form, so the token needs a Header")
	}
	return nil
}

// tokenPage is the page where an actor gets a token, or "".
func (t Token) tokenPage(name string) string {
	if page, ok := t.FromFor[name]; ok {
		return page
	}
	return t.From
}

// openPage says how an actor asks for a token page. Placeholders point to a
// fresh object of the actor's own user.
func (r *runner) openPage(pl plan, page, name string) (pattern, Request, Params, *problem) {
	of := pl
	of.pattern, _ = parsePattern(page)
	of.request = r.requestFor(of.pattern).withoutBody()
	fail := func(reason string) (pattern, Request, Params, *problem) {
		return of.pattern, of.request, nil, &problem{title: "no CSRF token for " + name, reason: reason}
	}
	if len(of.keys()) == 0 {
		return of.pattern, of.request, Params{}, nil
	}
	var created map[string]Params
	if len(pl.kinds) > 0 {
		user := r.userOf(name)
		if own, _ := r.ownersFor(name, pl.owners); len(own) > 0 {
			user = own[0]
		}
		if pl.link != nil && r.sendsCode(of.pattern, of.request) && !slices.Contains(pl.owners, user) {
			user = pl.owners[0] // the code is enough to open the page
		}
		if user == "" || !slices.Contains(pl.owners, user) {
			return fail("the page needs an object, and this actor cannot own one; name another page in FromFor")
		}
		var prob *problem
		if created, prob = r.create(pl, name, user, newMarker()); prob != nil {
			return of.pattern, of.request, nil, prob
		}
	}
	if of.request.Params == nil {
		of.request.Params = pl.request.Params
	}
	if pl.fresh != nil {
		of.request.Params = maps.Clone(of.request.Params)
		if of.request.Params == nil {
			of.request.Params = Params{}
		}
		maps.Copy(of.request.Params, pl.fresh)
	}
	values, missing := of.resolve(created)
	if missing != "" {
		return fail("nothing fills {" + missing + "} of the page")
	}
	return of.pattern, of.request, values, nil
}

// withToken returns the login and the request with a token of the actor.
func (r *runner) withToken(pl plan, c cell, s session) (session, Request, *problem) {
	q := pl.request
	if !q.Token.used() {
		return s, q, nil
	}
	page := q.Token.tokenPage(c.name)
	if page == "" {
		note(&r.report.noToken, pl.pattern.String()+" as "+c.name)
		return s, q, nil
	}
	fail := func(reason string, status int) (session, Request, *problem) {
		return s, q, &problem{title: "no CSRF token for " + c.name, reason: reason, status: status}
	}
	p, request, values, prob := r.openPage(pl, page, c.name)
	if prob != nil {
		return s, q, prob
	}
	// The page may start a new session, or end the one of the actor. LoginCheck
	// tells, but it may replace the token, so the page is opened once more.
	token := ""
	for visit := range 2 {
		res, prob := r.send(s, p, values, request, "")
		if prob != nil {
			return s, q, prob
		}
		token = ""
		if res.status < 300 {
			token = findToken(res.body, q.Token.Field)
		}
		if token == "" {
			return fail("the page does not show it to this actor; name another page in FromFor", res.status)
		}
		// A browser would send the cookies of the page back.
		s.cookies = append(slices.Clone(s.cookies), (&http.Response{Header: res.header}).Cookies()...)
		if visit > 0 || s.actor == nil {
			break
		}
		alive, prob := r.idle(s)
		if prob != nil {
			return s, q, prob
		}
		if alive.status >= 400 || !alive.contains(s.actor.Sees) {
			return fail("after the page with the token, LoginCheck no longer shows the text in Sees; the page may be the login page, so name another one in FromFor", alive.status)
		}
	}
	s.token = token
	if q.Token.Header != "" {
		if strings.ContainsAny(token, "\r\n\x00") {
			return fail("it holds a line break, which no header can", 0)
		}
		s.tokenHeader = q.Token.Header
		return s, q, nil
	}
	q.Body = q.Token.inBody(q.Body, token)
	return s, q, nil
}

// inBody puts a token in front of the form, because the first value of a name
// counts.
func (t Token) inBody(b Body, token string) Body {
	field := url.QueryEscape(t.Field) + "=" + url.QueryEscape(token)
	if b.Data != "" {
		field += "&"
	}
	b.Data = field + b.Data
	if b.ContentType == "" {
		b.ContentType = formType
	}
	return b
}

// strangers finds the actors who are answered on their token page like a visitor
// without a login, while an actor who may use the route is not. What they get
// there is the login page, and its token may not fit their login: the defence
// against CSRF then refuses them, and that says nothing about permissions.
//
// A page that is the same for everybody is fine.
func (r *runner) strangers(pl plan) []string {
	var out, checked []string
	if !pl.request.Token.used() {
		return nil
	}
	clear(r.alive)
	for _, c := range pl.cells {
		page := pl.request.Token.tokenPage(c.name)
		if c.allowed || c.name == Anonymous || page == "" || slices.Contains(checked, c.name) {
			continue
		}
		checked = append(checked, c.name)
		if r.likeVisitor(pl, page, c.name) && slices.ContainsFunc(pl.cells, func(a cell) bool {
			return a.allowed && a.name != c.name && !r.likeVisitor(pl, page, a.name)
		}) {
			out = append(out, c.name)
		}
	}
	return out
}

// likeVisitor compares what an actor and an anonymous visitor get on a page. A
// token that stays the same for the login and is new for each visitor belongs to
// the login, so that is a difference.
func (r *runner) likeVisitor(pl plan, page, name string) bool {
	p, request, values, prob := r.openPage(pl, page, name)
	if prob != nil {
		return false
	}
	s, prob := r.signIn(name, false)
	if prob != nil {
		return false
	}
	var answers [2][]outcome // of the actor, of the visitor
	// A text of the page that is chosen by chance may stay the same on one side only. That
	// counts as a difference here, so it takes more rounds to rule it out.
	for round := 1; round <= 2*surely; round++ {
		for i := range 2 {
			side, as := (i+round)%2, s // in turn, as in sameAsMissing
			if side == 1 {
				as = session{}
			}
			res, prob := r.send(as, p, values, request, "")
			if prob != nil {
				return false
			}
			answers[side] = append(answers[side], outcome{exchange: res, path: decode(p.fill(values)), params: values})
		}
		if round%2 == 0 && compareAnswers(answers[0], answers[1]) == alike {
			return true
		}
	}
	return false
}

// addPageCookies replaces cookies of the same name, as a browser does.
func addPageCookies(req *http.Request, cookies []*http.Cookie) {
	for _, c := range cookies {
		var kept []string
		for _, line := range req.Header.Values("Cookie") {
			for part := range strings.SplitSeq(line, ";") {
				if name, _, _ := strings.Cut(strings.TrimSpace(part), "="); name != "" && name != c.Name {
					kept = append(kept, strings.TrimSpace(part))
				}
			}
		}
		req.Header.Del("Cookie")
		if len(kept) > 0 {
			req.Header.Set("Cookie", strings.Join(kept, "; "))
		}
		if c.MaxAge >= 0 && (c.Expires.IsZero() || c.MaxAge > 0 || c.Expires.After(time.Now())) {
			req.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value, Quoted: c.Quoted})
		}
	}
}

// findToken returns the value of the first input, or the content of the first
// meta element, with this name. It understands enough HTML for that: comments,
// scripts and text areas are skipped.
func findToken(page, name string) string {
	for {
		i := strings.IndexByte(page, '<')
		if i < 0 {
			return ""
		}
		page = page[i:]
		if strings.HasPrefix(page, "<!--") {
			end := strings.Index(page[4:], "-->")
			if end < 0 {
				return ""
			}
			page = page[4+end+3:]
			continue
		}
		var tag string
		var attrs map[string]string
		tag, attrs, page = readTag(page[1:])
		switch tag {
		case "input":
			if attrs["name"] == name && attrs["value"] != "" {
				return attrs["value"]
			}
		case "meta":
			if attrs["name"] == name && attrs["content"] != "" {
				return attrs["content"]
			}
		case "script", "style", "textarea", "title":
			end := strings.Index(asciiLower(page), "</"+tag)
			if end < 0 {
				return ""
			}
			page = page[end:]
		}
	}
}

const htmlSpace = " \t\r\n\f"

// readTag reads the inside of a tag and returns what comes after it.
func readTag(s string) (tag string, attrs map[string]string, rest string) {
	n := strings.IndexAny(s, htmlSpace+"/><")
	if n <= 0 {
		return "", nil, s
	}
	tag, s = asciiLower(s[:n]), s[n:]
	attrs = map[string]string{}
	for {
		s = strings.TrimLeft(s, htmlSpace+"/")
		if s == "" {
			return tag, attrs, ""
		}
		if s[0] == '>' {
			return tag, attrs, s[1:]
		}
		n := strings.IndexAny(s[1:], htmlSpace+"/>=") + 1
		if n == 0 {
			return tag, attrs, ""
		}
		key, value := asciiLower(s[:n]), ""
		s = strings.TrimLeft(s[n:], htmlSpace)
		if strings.HasPrefix(s, "=") {
			s = strings.TrimLeft(s[1:], htmlSpace)
			if s != "" && (s[0] == '"' || s[0] == '\'') {
				end := strings.IndexByte(s[1:], s[0])
				if end < 0 {
					return tag, attrs, ""
				}
				value, s = s[1:1+end], s[end+2:]
			} else {
				end := strings.IndexAny(s, htmlSpace+">")
				if end < 0 {
					end = len(s)
				}
				value, s = s[:end], s[end:]
			}
		}
		if _, ok := attrs[key]; !ok {
			attrs[key] = html.UnescapeString(value)
		}
	}
}

// asciiLower keeps the length, so that positions stay valid.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}
