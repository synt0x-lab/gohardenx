package attack

import (
	"cmp"
	"fmt"
	"net/http"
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
)

// attackRedirect gives a route an address in every parameter that may say where to go. A
// public page often leads somebody on only if they are signed in, such as a login page. So
// signedIn is tried as well, if there is one.
func (r *runner) attackRedirect(pl plan, g success, signedIn *success) {
	p, all := pl.pattern, []redirects{}
	for _, inJSON := range []bool{false, true} {
		if inJSON && !pl.request.Body.isObject() {
			break
		}
		all = append(all, r.redirectAs(pl, g, inJSON))
		if signedIn != nil {
			all = append(all, r.redirectAs(pl, *signedIn, inJSON))
		}
	}
	switch {
	case slices.Contains(all, saidAlready):
	case len(pl.request.RedirectIn) > 0 && !slices.Contains(all, triedForeign):
		note(&r.report.redirectNamed, p.String())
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
		safe, ok := r.redirectAbroad(pl, g.cell, name, inJSON)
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
// browser would open.
func (r *runner) redirectAbroad(pl plan, c cell, name string, inJSON bool) (safe, ok bool) {
	p := pl.pattern
	scheme, host := r.spec.Target.origin(p)
	own := (&url.URL{Host: host}).Hostname()
	if strings.Contains(own, ":") {
		own = "localhost" // no name can begin with an IPv6 address
	}
	fill := func(form, foreign string) string {
		return strings.NewReplacer("{host}", foreign, "{own}", own, "{other}", map[string]string{"http": "https", "https": "http"}[scheme]).Replace(form)
	}
	where, field := "the parameter "+name, name
	if inJSON {
		where, field = "the field "+name+" of the JSON body", name+" of the JSON body"
	}
	var addresses []string
	status := 0
	for _, form := range foreignForms {
		foreign := newMarker()[3:15] + ".attacker.example"
		res, ok := r.askRedirect(pl, c, []string{name}, false, inJSON, func(int) string { return fill(form, foreign) })
		if !ok {
			return false, false
		}
		if at, valid := hostOf(scheme, host, res.header.Get("Location")); leads(res) && valid && strings.HasSuffix(at, foreign) {
			addresses = append(addresses, fill(form, "attacker.example"))
			status = cmp.Or(status, res.status)
		}
	}
	if len(addresses) == 0 {
		return true, true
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
