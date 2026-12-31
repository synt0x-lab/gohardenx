package attack

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// Redirects that a request can send elsewhere. A link to the real application then ends on a
// page of the attacker.

// redirectNames are usual names of a parameter that says where to go next.
var redirectNames = []string{
	"next", "url", "redirect", "redirect_to", "redirect_uri", "redirect_url", "redirectTo", "redirectUrl",
	"return", "return_to", "return_url", "returnTo", "returnUrl", "continue", "dest", "destination",
	"goto", "target", "to", "back", "callback", "forward",
}

// foreignForms are ways to write an address of another host that a check may take for one of
// the application. {host} is the foreign host, {own} the name of the application, and {other}
// the scheme that it does not use. In Location, Chromium leaves out the tab, as the URL
// standard says, and Firefox does not. Both follow all the others.
var foreignForms = []string{
	"https://{host}/", "//{host}/", `/\{host}/`, `\\{host}/`, "{other}:{host}/", "/\t/{host}/", "https://{own}.{host}/", "https://{own}@{host}/",
}

// laterForms are newer than v0.7.0. Each gets past a check that stops all the others. They are only tried if no
// other form works, and only until one does, so that the evidence of older findings stays the same. {scheme} and
// {here} are those of the application, {here} with its port.
var laterForms = []string{
	`/./\{host}/`,                // http.Redirect shortens it to /\{host}/
	"/#/../\t/{host}/",           // and this to /<tab>/{host}/. After a #, url.Parse allows a tab.
	"///{host}/",                 // url.Parse finds no host
	"/%2f @{host}/",              // Path and String of url.Parse begin with two slashes, also if the check was of the text before
	"/%09/{host}/",               // Path has a tab, also if the check was of Path
	"{scheme}:///{host}/",        // no host, and a harmless Path
	"{scheme}://{here}//{host}/", // the host is right, but Path alone leads away
	"%2f@{host}/",                // after the address of the application, all of that becomes a user name
	lookalike,
}

// lookalike has {like}, a foreign host whose name ends like the one of the application.
const lookalike = "{scheme}://{like}/"

// maxRedirects is the number of usual names that are tried one after the other on a route, if
// each of them works. Those in RedirectIn do not count.
const maxRedirects = 4

// What became of the addresses that somebody sent to a route.
type redirects int

const (
	noRedirect  redirects = iota // the answer never leads anywhere
	fixedTarget                  // no name changed where it leads
	triedForeign
	saidAlready // a finding, or it could not be judged
	notTried    // the report lists it
)

// attackRedirect gives a route an address in every parameter that may say where to go. A
// public page often leads somebody on only if they are signed in, such as a login page. So
// signedIn is tried as well, if there is one.
func (r *runner) attackRedirect(pl plan, g success, signedIn *success) {
	p, all, there := pl.pattern, []redirects{}, []redirects{}
	for _, inJSON := range []bool{false, true} {
		if inJSON && !pl.request.Body.isObject() {
			break
		}
		all, there = append(all, r.redirectAs(pl, g, inJSON)), append(there, r.redirectThere(pl, g, inJSON)...)
		if signedIn != nil {
			all, there = append(all, r.redirectAs(pl, *signedIn, inJSON)), append(there, r.redirectThere(pl, *signedIn, inJSON)...)
		}
	}
	switch {
	case slices.Contains(slices.Concat(all, there), saidAlready):
	case len(pl.request.RedirectIn) > 0 && !slices.Contains(all, triedForeign):
		note(&r.report.redirectNamed, p.String())
	case slices.Contains(there, triedForeign) || slices.Contains(there, notTried):
	case slices.Contains(all, fixedTarget):
		note(&r.report.redirectUnknown, p.String())
	}
}

// redirectAs first sends a harmless address of the application in every parameter. If the
// answer does not lead there, foreign ones would show nothing. If it does, the answer tells
// which parameter works. That one gets the foreign addresses, and is then left away, because
// it may hide another one that the application only looks at without it. The names go in the
// query and in a form, or in a JSON object. Never in both at once: a strict reader of JSON may
// refuse a field that it does not know, and then the query would not be tried.
func (r *runner) redirectAs(pl plan, g success, inJSON bool) redirects {
	p := pl.pattern
	was := leads(g.out.exchange)
	named := pl.request.RedirectIn
	names := slices.Clone(named)
	for _, n := range redirectNames {
		if !slices.Contains(names, n) && !pl.request.sets(n, inJSON) {
			names = append(names, n)
		}
	}
	tried, usual, found := 0, 0, false
	for len(names) > 0 {
		// A write that led nowhere so far is only asked once more, just in case. It may fail for
		// a reason of its own, such as a second request in the same second: that is no finding.
		// The same goes for fields that nobody named.
		guess := len(names) > len(named) && (inJSON || p.method != http.MethodGet && !was)
		name, last, ok := r.redirectName(pl, g.cell, names, was, guess, inJSON)
		if !ok {
			return saidAlready
		}
		was = was || leads(last)
		if name == "" && last.status >= 400 && g.out.status < 400 { // it may take no parameter that it does not know
			if tried == 0 && len(named) == 0 {
				note(&r.report.redirectRefused, p.String()+map[bool]string{true: ", in the JSON body"}[inJSON])
			}
			if len(named) > 0 && len(names) > len(named) {
				names = slices.DeleteFunc(names, func(n string) bool { return !slices.Contains(named, n) })
				continue
			}
		}
		if name == "" {
			break
		}
		if !slices.Contains(named, name) {
			if usual == maxRedirects {
				note(&r.report.redirectMore, p.String())
				names = slices.DeleteFunc(names, func(n string) bool { return !slices.Contains(named, n) })
				continue
			}
			usual++
		}
		safe, ok := r.redirectAbroad(pl, g.cell, name, false, inJSON)
		if !ok {
			return saidAlready
		}
		found = found || !safe // the others are tried too, because this one may be accepted already
		tried++
		names = slices.DeleteFunc(names, func(n string) bool { return n == name })
	}
	switch {
	case found:
		return saidAlready
	case tried > 0:
		r.report.hold(p.String(), false)
		return triedForeign
	case was:
		return fixedTarget
	}
	return noRedirect
}

// redirectThere is for the usual names that the ordinary request already has. It may need their values, such as
// the receiver in "to", so another one is only sent if the answer led to the page in the value. They are
// tried after the others and one by one: a check of this one would hide what the others do. An error is
// no problem to report, because nobody asked for this. The name is listed then.
func (r *runner) redirectThere(pl plan, g success, inJSON bool) (out []redirects) {
	for _, n := range redirectNames {
		if !pl.request.sets(n, inJSON) || slices.ContainsFunc(pl.request.RedirectIn, func(s string) bool { return s == n || inJSON && strings.EqualFold(s, n) }) {
			continue
		}
		scheme, host := r.spec.Target.origin(pl.pattern)
		result := notTried
		if ledTo(g.out.exchange, scheme+"://"+host, pl.request.textOf(n, g.out, inJSON)) {
			name, _, ok := r.redirectName(pl, g.cell, []string{n}, true, true, inJSON)
			if !ok {
				return append(out, saidAlready)
			}
			switch safe, ok := r.redirectAbroad(pl, g.cell, n, true, inJSON); {
			case !safe:
				result = saidAlready
			case !ok:
			case name != "":
				r.report.hold(pl.pattern.String(), false)
				result = triedForeign
			default:
				result = fixedTarget
			}
		}
		if result == notTried {
			if !leads(g.out.exchange) {
				continue
			}
			note(&r.report.redirectThere, pl.pattern.String()+": "+n+map[bool]string{true: ", in the JSON body"}[inJSON])
		}
		out = append(out, result)
	}
	return out
}

// ledTo reports whether an answer leads to the page of the application that is in the text.
func ledTo(res exchange, origin, text string) bool {
	asked, err := url.Parse(strings.TrimPrefix(text, origin))
	to, err2 := url.Parse(strings.TrimPrefix(res.header.Get("Location"), origin))
	return leads(res) && err == nil && err2 == nil && asked.Host == "" && to.Host == "" && strings.HasPrefix(asked.Path, "/") && asked.Path == to.Path
}

// textOf returns the value of a parameter or a field as it was sent.
func (q Request) textOf(name string, sent outcome, inJSON bool) string {
	body, prob := q.Body.fill(sent.params)
	if prob != nil {
		return ""
	}
	data := body.withMarker(sent.marker)
	if inJSON {
		var object map[string]any
		_ = json.Unmarshal([]byte(data), &object)
		for k, v := range object {
			if text, ok := v.(string); ok && strings.EqualFold(k, name) {
				return text
			}
		}
		return ""
	}
	if text, ok := q.Query[name]; ok {
		return fillText(text, sent.params, sent.marker)
	}
	form, _ := url.ParseQuery(data)
	return form.Get(name)
}

// askRedirect sends an address in each of the names.
// If the application fails, that is a problem to report, except for a guess.
func (r *runner) askRedirect(pl plan, c cell, names []string, guess, inJSON bool, address func(i int) string) (exchange, bool) {
	c.as = onRedirect
	if inJSON {
		pl.request.Body = pl.request.Body.withTexts(names, address)
	} else {
		pl.request = pl.request.redirected(names, address)
	}
	out := r.request(pl, c, nil, nil)
	if out.problem == nil && cannotJudge(out.status) && !guess {
		out.problem = failedFor("a request that names a page to go to", out.status)
	}
	if out.problem != nil {
		r.undecided(pl.pattern, *out.problem, c.name)
	}
	return out.exchange, out.problem == nil
}

// redirectName returns the name whose address the answer leads to, or "", and the last answer.
// If none leads anywhere, now or before, the path alone is enough.
func (r *runner) redirectName(pl plan, c cell, names []string, was, guess, inJSON bool) (name string, last exchange, ok bool) {
	scheme, host := r.spec.Target.origin(pl.pattern)
	page := "/" + newMarker()[3:15] + "-"
	for _, before := range []string{"", scheme + "://" + host} {
		res, ok := r.askRedirect(pl, c, names, guess, inJSON, func(i int) string { return before + page + strconv.Itoa(i) })
		if !ok {
			return "", res, false
		}
		last = res
		if name = followed(res, page, names); name != "" {
			return name, last, true
		}
		if !was && !leads(res) {
			break
		}
	}
	return "", last, true
}

// redirectAbroad sends addresses of foreign hosts in the parameter that works. It reports those that a
// browser would open. If it is a guess, an error is not reported, and only what was found counts.
func (r *runner) redirectAbroad(pl plan, c cell, name string, guess, inJSON bool) (safe, ok bool) {
	p := pl.pattern
	scheme, host := r.spec.Target.origin(p)
	own := (&url.URL{Host: host}).Hostname()
	_, notAName := netip.ParseAddr(own)
	where, field := "the parameter "+name, name
	if inJSON {
		where, field = "the field "+name+" of the JSON body", name+" of the JSON body"
	}
	status, failed := 0, false
	goesTo := func(foreign, address string) (yes, ok bool) {
		res, ok := r.askRedirect(pl, c, []string{name}, guess, inJSON, func(int) string { return address })
		if !ok {
			return false, false
		}
		failed = failed || cannotJudge(res.status)
		at, valid := hostOf(scheme, host, res.header.Get("Location"))
		if yes = leads(res) && valid && strings.HasSuffix(at, foreign); yes {
			status = cmp.Or(status, res.status)
		}
		return yes, true
	}
	var addresses []string
	for i, form := range slices.Concat(foreignForms, laterForms) {
		if i >= len(foreignForms) && len(addresses) > 0 {
			break
		}
		random := newMarker()[3:15]
		foreign := random + ".attacker.example"
		if form == lookalike {
			if notAName == nil {
				continue // no name ends with an address
			}
			foreign = random + strings.ToLower(own)
		}
		yes, ok := goesTo(foreign, writeForm(form, scheme, host, foreign, random))
		if _, domain, has := strings.Cut(own, "."); ok && yes && form == lookalike && has {
			// An application may allow every name below the same domain. Then this one is no mistake.
			neighbour := random + "." + domain
			yes, ok = goesTo(strings.ToLower(neighbour), scheme+"://"+strings.Replace(host, own, neighbour, 1)+"/")
			yes = !yes
		}
		if !ok {
			return false, false
		}
		if yes {
			addresses = append(addresses, writeForm(form, scheme, host, "attacker.example", "attacker"))
		}
	}
	if len(addresses) == 0 {
		return true, !failed
	}
	f := proven(openRedirect, p.String())
	for i, address := range addresses {
		f.what = append(f.what, where+", written like "+address)
		addresses[i] = strconv.Quote(address)
	}
	f.evidence = "the answer leads a browser to a foreign host that was in " + where + ", written like " + strings.Join(addresses, ", ")
	f.repeat = fmt.Sprintf("%s as %s, with %s in %s (credentials omitted)", p, c.name, addresses[0], field)
	r.report.add(f, c.name, "", status)
	return false, true
}

// writeForm returns an address in one of the forms. In a lookalike, like stands before the name of the application.
func writeForm(form, scheme, host, foreign, like string) string {
	own := (&url.URL{Host: host}).Hostname()
	if strings.Contains(own, ":") {
		own = "localhost" // no name can begin with an IPv6 address
	}
	return strings.NewReplacer("{host}", foreign, "{own}", own, "{other}", map[string]string{"http": "https", "https": "http"}[scheme],
		"{scheme}", scheme, "{here}", host, "{like}", like+host).Replace(form)
}

// leads reports whether a browser goes on to the address in Location.
func leads(res exchange) bool {
	return slices.Contains([]int{301, 302, 303, 307, 308}, res.status) && res.header.Get("Location") != ""
}

// followed returns the name whose page the answer leads to, or "".
func followed(res exchange, page string, names []string) string {
	to, err := url.Parse(res.header.Get("Location"))
	if err != nil || !leads(res) {
		return ""
	}
	at := strings.Index(to.Path, page)
	if at < 0 {
		return ""
	}
	i, err := strconv.Atoi(to.Path[at+len(page):])
	if err != nil || i >= len(names) {
		return ""
	}
	return names[i]
}

// sets reports whether the ordinary request has a parameter or a field of this name, which must keep
// its value.
func (q Request) sets(name string, inJSON bool) bool {
	if inJSON {
		return slices.ContainsFunc(q.Body.fields(), func(f jsonField) bool { return strings.EqualFold(f.name, name) })
	}
	if _, ok := q.Query[name]; ok {
		return true
	}
	if q.Body.kind() != formBody {
		return false
	}
	form, _ := url.ParseQuery(q.Body.Data)
	return form.Has(name)
}

// redirected adds an address in each of the names to the query and to a form.
func (q Request) redirected(names []string, address func(i int) string) Request {
	query, form := map[string]string{}, url.Values{}
	for k, v := range q.Query {
		query[k] = v
	}
	if q.Body.kind() == formBody {
		form, _ = url.ParseQuery(q.Body.Data)
	}
	for i, n := range names {
		query[n] = address(i)
		form.Set(n, address(i))
	}
	q.Query = query
	if q.Body.kind() == formBody {
		q.Body.Data = form.Encode()
	}
	return q
}

// hostOf returns the host that a browser opens for a Location on a page of the application.
// It follows the URL standard (https://url.spec.whatwg.org), because url.Parse does not: for
// a browser, a backslash is a slash, and tabs and line breaks are not there at all. If valid
// is false, the browser opens no page of a host. Names in other scripts are not converted.
func hostOf(scheme, host, location string) (name string, valid bool) {
	s := strings.TrimFunc(location, func(c rune) bool { return c <= ' ' })
	s = strings.NewReplacer("\t", "", "\n", "", "\r", "").Replace(s)
	own := strings.ToLower((&url.URL{Host: host}).Hostname())
	slashes := func(s string, n int) bool { return len(s) >= n && strings.Trim(s[:n], `/\`) == "" }
	named, rest, _ := strings.Cut(s, ":")
	switch {
	case isScheme(named) && len(named) < len(s):
		if named = strings.ToLower(named); named != "http" && named != "https" {
			return "", false
		}
		if named == scheme && !slashes(rest, 2) {
			return own, true // without two slashes, it is a path of this page
		}
		s = rest
	case !slashes(s, 2):
		return own, true
	}
	s = strings.TrimLeft(s, `/\`)
	if i := strings.IndexAny(s, `/\?#`); i >= 0 {
		s = s[:i]
	}
	s = s[strings.LastIndexByte(s, '@')+1:]
	if i := strings.LastIndexByte(s, ':'); i > strings.LastIndexByte(s, ']') {
		if port := s[i+1:]; port != "" {
			if n, err := strconv.ParseUint(port, 10, 16); err != nil || strings.HasPrefix(port, "+") || n > 65535 {
				return "", false
			}
		}
		s = s[:i]
	}
	if strings.HasPrefix(s, "[") {
		u, err := url.Parse("http://" + s + "/")
		if err != nil || !strings.Contains(u.Hostname(), ":") {
			return "", false
		}
		return strings.ToLower(u.Hostname()), true
	}
	s, err := url.PathUnescape(s)
	if err != nil || s == "" || strings.ContainsFunc(s, func(c rune) bool { return c <= ' ' || c == 0x7f || strings.ContainsRune(`#/:<>?@[\]^|%`, c) }) {
		return "", false
	}
	return strings.ToLower(s), true
}

func isScheme(s string) bool {
	for i, c := range s {
		letter := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
		later := c >= '0' && c <= '9' || strings.ContainsRune("+-.", c)
		if !letter && (i == 0 || !later) {
			return false
		}
	}
	return s != ""
}
