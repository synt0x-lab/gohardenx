package attack

import (
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// Foreign hosts. The host of a request is what the browser had in the address, and anybody can let a name
// of their own point at a server. A page of that name is then the same site for the browser, and may read
// the answers. Links that the application makes from the host lead to that name too.

// foreignHost takes the place of the right one in a request.
type foreignHost struct {
	host      string
	forwarded string // for X-Forwarded-Host
}

// The ways to name a foreign host, in the words of the report and of the file of Spec.Baseline.
const (
	otherHost     = "a name that is not like yours"
	hostBegins    = "a name that begins with yours"
	hostEnds      = "a name that ends with yours"
	hostForwarded = "another name, with yours in X-Forwarded-Host"

	hostEndsShorter = hostEnds + " without its first " // see endsWithout
)

// foreignHosts returns hosts that are not that of the application, by what they are. All but the first
// get past a check that compares only a part, or that looks at another header.
func foreignHosts(host string) (kinds []string, hosts map[string]foreignHost) {
	chance := newMarker()[3:11]
	u := url.URL{Host: host}
	name, port := u.Hostname(), ""
	if u.Port() != "" {
		port = ":" + u.Port()
	}
	hosts = map[string]foreignHost{
		otherHost:     {host: chance + ".example" + port},
		hostForwarded: {host: chance + ".example" + port, forwarded: host},
	}
	if strings.Contains(name, ":") { // no name can begin or end with an IPv6 address
		return []string{otherHost, hostForwarded}, hosts
	}
	hosts[hostBegins] = foreignHost{host: name + "." + chance + ".example" + port}
	hosts[hostEnds] = foreignHost{host: chance + name + port}
	kinds = []string{hostForwarded, hostEnds}
	for i, domain := range shorterNames(name) {
		// Who answers for all names below a domain gets some of these too, but not every one.
		kinds = append(kinds, endsWithout(i+1))
		hosts[endsWithout(i+1)] = foreignHost{host: chance + domain + port}
	}
	kinds = append(kinds, hostBegins, otherHost)
	slices.Reverse(kinds) // the worst one first
	return kinds, hosts
}

// shorterNames returns a name without its first part, then without its first two, and so on, until two parts
// are left. Nobody can see in a name where the domain of its owner begins: it is example.com, and also
// example.co.uk.
func shorterNames(name string) []string {
	if _, err := netip.ParseAddr(name); err == nil {
		return nil
	}
	var out []string
	name = strings.TrimSuffix(name, ".")
	for strings.Count(name, ".") > 1 {
		_, name, _ = strings.Cut(name, ".")
		out = append(out, name)
	}
	return out
}

// endsWithout is the kind of a name that ends with the own one without its first n parts.
func endsWithout(n int) string {
	if n == 1 {
		return hostEndsShorter + "part"
	}
	return hostEndsShorter + strconv.Itoa(n) + " parts"
}

// wholeDomain returns the domain below which every name is answered, if only names that end like the own
// one got through and a shorter ending was refused. Otherwise, it returns "".
func wholeDomain(name string, answered []string) string {
	all, most := shorterNames(name), 0
	kinds := []string{hostEnds}
	for i := range all {
		kinds = append(kinds, endsWithout(i+1))
	}
	for _, kind := range answered {
		n := slices.Index(kinds, kind)
		if n < 0 {
			return ""
		}
		most = max(most, n)
	}
	if most == len(all) {
		return ""
	}
	return all[most]
}

// put changes a request that is ready to be sent, also with its credentials.
func (f *foreignHost) put(req *http.Request, overNetwork bool) {
	req.Host = f.host
	if !overNetwork { // there, the address says for whom the certificate must be
		req.URL.Host = f.host
	}
	if f.forwarded != "" {
		req.Header.Set("X-Forwarded-Host", f.forwarded)
	} else if req.Header.Get("X-Forwarded-Host") != "" { // the test plays a proxy, which passes on what it got
		req.Header.Set("X-Forwarded-Host", f.host)
	}
}

// attackHost asks for a page under names that are not those of the application, as somebody who may open
// it.
func (r *runner) attackHost(pl plan, got []success) {
	p := pl.pattern
	if len(r.spec.Hosts) == 0 || p.method != http.MethodGet {
		return
	}
	at := slices.IndexFunc(got, func(g success) bool { return r.showsPage(g.cell.name, g.out) })
	if at < 0 {
		note(&r.report.hostUnproven, p.String())
		return
	}
	v := got[at]
	_, own := r.spec.Target.origin(p)
	kinds, hosts := foreignHosts(own)
	_, unchecked := v.out.guard.Host()
	switch {
	case p.host != "":
		note(&r.report.hostInPattern, p.String())
		return
	case unchecked:
		note(&r.report.hostOff, p.String())
		return
	case slices.ContainsFunc(kinds, func(kind string) bool { return r.untested(p, hosts[kind].host, p.fill(v.out.params)) }):
		note(&r.report.hostUntried, p.String())
		return
	}
	var answered []string
	var prob *problem
	status := 0
	for _, kind := range kinds {
		c, foreign := v.cell, hosts[kind]
		c.as, c.host = onHost, &foreign
		out := r.request(pl, c, nil, nil)
		if prob = out.problem; prob == nil && r.showsPage(c.name, out) {
			answered, status = append(answered, kind), out.status
			if kind == otherHost {
				break // the others are no news then
			}
		} else if prob == nil && !r.refusesHost(c.name, foreign.host, out) {
			prob = &problem{title: "cannot tell whether a foreign host was refused", status: out.status,
				reason: "the answer is neither an error, nor a redirect to one of Spec.Hosts, nor a known refusal, and it does not show what the right one shows"}
			if cannotJudge(out.status) {
				prob = failedFor("a request for a foreign host", out.status)
			}
		}
		if prob != nil {
			r.undecided(p, *prob, c.name)
			break
		}
	}
	if len(answered) > 0 {
		f := proven(foreignHostAnswered, p.String())
		f.perRoute, f.advised, f.what = true, true, answered
		f.evidence = "the application answered for " + strings.Join(answered, ", and for ") + ", with the text in Sees or Shows or the marker of an object; " +
			"refuse every host that is not yours, for example with Basics.Hosts of guard"
		if slices.Contains(answered, hostForwarded) {
			f.evidence += ". The application believed X-Forwarded-Host, and everybody can send that. If a proxy in front always replaces it, " +
				"nobody gets so far: then accept this with an Exception that says so"
		}
		if domain := wholeDomain((&url.URL{Host: own}).Hostname(), answered); domain != "" {
			f.evidence += ". If every name below " + domain + " is yours, accept this with an Exception that says so"
		}
		f.repeat = "one of these with " + r.hostInWords(p, answered[0]) + ", as somebody who may use it (credentials omitted)"
		r.report.add(f, "", "", status)
	} else if prob == nil {
		r.report.hold(p.String(), false)
	}
}

// hostInWords is the header of such a request. It has no chance and no port, so that the text stays the same.
func (r *runner) hostInWords(p pattern, kind string) string {
	_, host := r.spec.Target.origin(p)
	name := (&url.URL{Host: host}).Hostname()
	switch kind {
	case hostBegins:
		return "Host: " + name + ".attacker.example"
	case hostEnds:
		return "Host: attacker" + name
	case hostForwarded:
		return "Host: attacker.example and X-Forwarded-Host: " + host
	}
	for i, domain := range shorterNames(name) {
		if kind == endsWithout(i+1) {
			return "Host: attacker" + domain
		}
	}
	return "Host: attacker.example"
}

// showsPage reports whether an answer is the page that this actor may see.
func (r *runner) showsPage(actor string, out outcome) bool {
	if out.problem != nil || out.status >= 300 {
		return false
	}
	a := r.actor(actor)
	return out.sawMarker || out.sawText || a != nil && out.contains(a.Sees)
}

// refusesHost reports whether an answer without the page is a refusal.
func (r *runner) refusesHost(actor, foreign string, out outcome) bool {
	if out.status >= 400 {
		return !cannotJudge(out.status)
	}
	if leads(out.exchange) {
		scheme, _ := r.spec.Target.origin(pattern{})
		to, valid := hostOf(scheme, foreign, out.header.Get("Location"))
		if valid && slices.ContainsFunc(r.spec.Hosts, func(h string) bool { return plainHost(h) == plainHost(to) }) {
			return true
		}
	}
	return r.isRefusal(out, actor)
}

// plainHost is a host in the one form in which hosts are compared, without a port and brackets.
func plainHost(host string) string {
	if !strings.Contains(host, ":") || strings.HasPrefix(host, "[") || strings.Count(host, ":") == 1 {
		host = (&url.URL{Host: host}).Hostname()
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if a, err := netip.ParseAddr(host); err == nil {
		return a.String()
	}
	return host
}

// useHosts makes the first name the host of all requests, unless the Target has one.
func (s *Spec) useHosts() {
	if len(s.Hosts) > 0 && s.Target.host == "" {
		s.Target.host = strings.ToLower(strings.TrimSuffix(s.Hosts[0], "."))
	}
}

// wrongHosts says what is wrong with Hosts, or returns nothing.
func (s Spec) wrongHosts() (title, reason string) {
	for _, h := range s.Hosts {
		u, err := url.Parse("http://" + h + "/")
		if err != nil || u.Host != h || u.Hostname() == "" || u.Port() != "" || strings.HasSuffix(h, ":") ||
			strings.ContainsFunc(h, func(c rune) bool { return c <= ' ' || c >= 127 || c == '*' }) {
			return "bad Hosts", "each must be a name without a scheme and a port, such as \"app.example.com\", and without a pattern"
		}
	}
	if len(s.Hosts) == 0 || slices.ContainsFunc(s.Hosts, func(h string) bool { return plainHost(h) == plainHost(s.Target.host) }) {
		return "", ""
	}
	return "Hosts does not have the host of the Target", "all requests are for \"" + s.Target.host + "\"; add it to Hosts, without the port, if browsers open the application so; " +
		"or give the Target one of the names with WithHost"
}

const guardRefusesHost = "guard refuses the host of the test"

// refusedHost explains why every answer would be a refusal. Without it, the attacks would look for the
// mistake in the login.
func (r *runner) refusedHost(p pattern, host string) *problem {
	reason := "Basics.Hosts does not have \"" + host + "\"; "
	switch {
	case p.host != "":
		reason += "it is in the pattern of the route, so no browser can open that"
	case len(r.spec.Hosts) > 0:
		reason += "Spec.Hosts and Target.WithHost must have names of Basics.Hosts"
	default:
		reason += "set Spec.Hosts to the names of your application"
	}
	return &problem{title: guardRefusesHost, reason: reason, global: p.host == ""}
}
