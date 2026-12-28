package attack

import (
	"fmt"
	"net/url"
	pathpkg "path"
	"strings"

	"github.com/synt0x-lab/gohardenx/access"
)

// LeftOut is a group of routes that are left out for the same reason. Use keyed literals:
// more fields may be added.
//
//	{
//		Routes: []string{"GET /healthz", "/ (fallback)"},
//		Reason: "public, and without data of users",
//	}
type LeftOut struct {
	// Routes are written as in Spec.Routes. A pattern stands only for itself, never for
	// other routes that it matches.
	Routes []string
	// Reason says why they are not attacked, for example which other test covers them.
	Reason string
}

// invalid says what is missing in the group, or nothing.
func (l LeftOut) invalid() string {
	switch {
	case oneLine(l.Reason) == "":
		return "it needs a Reason"
	case len(l.Routes) == 0:
		return "it needs Routes"
	}
	return ""
}

// leaveOut returns the routes that are not attacked. Each mistake in the list is a finding.
func (r *runner) leaveOut(registered map[string]bool, rules map[string]access.Rule) map[string]bool {
	out, seen := map[string]bool{}, map[string]bool{}
	for _, l := range r.spec.LeftOut {
		group := LeftOut{Reason: l.Reason}
		for _, s := range l.Routes {
			wrong := func(title, reason string) {
				r.report.add(finding{verdict: inconclusive, coverage: true, route: oneLine(s), title: title, evidence: reason}, "", "", 0)
			}
			p, err := parsePattern(s)
			name := p.String()
			switch {
			case err != nil || !registered[name]:
				wrong("LeftOut names a route that does not exist", "Routes does not list exactly this pattern; remove it, or copy the pattern from there")
			case seen[name]:
				wrong("LeftOut names a route twice", "one reason is enough")
			case len(rulesFor(p, registered, rules)) > 0:
				wrong(leftWithRule, "a route is either attacked or left out; remove one of the two")
			default:
				out[name] = true
				group.Routes = append(group.Routes, name)
			}
			seen[name] = true
		}
		if len(group.Routes) > 0 {
			r.report.leftOut = append(r.report.leftOut, group)
		}
	}
	r.report.leftCount = len(out)
	return out
}

// rulesFor returns the keys of the rules about a route. For a pattern without a method, those are the
// rules for any method, unless a route of its own has this method.
func rulesFor(p pattern, registered map[string]bool, rules map[string]access.Rule) []string {
	var out []string
	for _, key := range sortedKeys(rules) {
		q, err := parsePattern(key)
		if err == nil && (q == p || p.method == "" && q.withMethod("") == p && !registered[q.String()]) {
			out = append(out, key)
		}
	}
	return out
}

// pages lists the routes that the attacks open besides those that they attack.
func (r *runner) pages() map[string]bool {
	out := map[string]bool{}
	add := func(s string) {
		if p, err := parsePattern(s); err == nil && s != "" {
			out[p.String()] = true
		}
	}
	for _, l := range r.logins {
		add(l.pattern.String())
	}
	for _, o := range r.spec.Objects {
		add(o.Read)
	}
	for _, q := range r.spec.Requests {
		add(q.Token.From)
		for _, page := range q.Token.FromFor {
			add(page)
		}
		for _, e := range q.Extra {
			add(e.Read)
		}
	}
	for _, s := range r.spec.Sessions {
		add(s.Logout)
		add(s.EndOthers)
		add(s.SignIn)
	}
	for _, p := range r.spec.accountForms() {
		add(p.String())
	}
	return out
}

// serving returns the route that serves an address, other than the fallback, or "". If in
// doubt, a route does: methods, upper and lower case and a slash at the end are ignored,
// because routers differ there, and an answer of another route would say nothing about the
// fallback.
func (r *runner) serving(host, path string) string {
	for _, s := range r.spec.Routes {
		p, err := parsePattern(s)
		if err == nil && !p.fallback && p.serves(host, path) {
			return p.String()
		}
	}
	return ""
}

// serves reports whether an address may belong to the route. The fallback serves any.
func (p pattern) serves(host, path string) bool {
	if p.host != "" && !strings.EqualFold(p.host, withoutPort(host)) && !strings.EqualFold(p.host, host) {
		return false
	}
	return p.fallback || fits(segments(strings.TrimSuffix(p.path, "{$}")), segments(path), strings.HasSuffix(p.path, "/"))
}

func withoutPort(host string) string {
	if i := strings.LastIndexByte(host, ':'); i >= 0 && !strings.HasSuffix(host, "]") {
		return host[:i]
	}
	return host
}

// segments cuts a path, without the slashes at both ends.
func segments(path string) []string {
	if path = strings.Trim(path, "/"); path == "" {
		return nil
	}
	return strings.Split(path, "/")
}

// fits compares a pattern with an address. A prefix also serves what is below it. What
// looks like a placeholder of any router fits everything.
func fits(pattern, at []string, prefix bool) bool {
	for i, seg := range pattern {
		if strings.Contains(seg, "...}") || strings.Contains(seg, "*") {
			return true
		}
		if i >= len(at) {
			return false
		}
		any := strings.Contains(seg, "{") || strings.HasPrefix(seg, ":")
		if !any && !strings.EqualFold(unescape(seg), unescape(at[i])) {
			return false
		}
	}
	return prefix || len(at) == len(pattern)
}

func unescape(s string) string {
	if out, err := url.PathUnescape(s); err == nil {
		return out
	}
	return s
}

// unserved returns the rest of an address that no route serves, if there is one. It has
// more segments than any route, so that none with a fixed number of placeholders fits, and
// otherwise fewer.
func (r *runner) unserved(host string) string {
	most := 0
	for _, s := range r.spec.Routes {
		if p, err := parsePattern(s); err == nil {
			most = max(most, len(segments(p.path)))
		}
	}
	first := ""
	for _, n := range append([]int{most + 1}, upTo(most)...) {
		parts := make([]string, n)
		for i := range parts {
			parts[i] = r.nowhere
		}
		tail := strings.Join(parts, "/")
		if first == "" {
			first = tail
		}
		if r.serving(host, "/"+tail) == "" {
			return tail
		}
	}
	return first // send refuses it and names the route
}

func upTo(n int) []int {
	out := make([]int, n)
	for i := range out {
		out[i] = i + 1
	}
	return out
}

// reachesFallback makes sure that a request for the fallback is not answered by a route.
func (r *runner) reachesFallback(p pattern, host, path string) *problem {
	if !p.fallback {
		return nil
	}
	other := r.serving(host, path)
	if other == "" { // some routers clean an address first
		other = r.serving(host, pathpkg.Clean(path))
	}
	if other != "" {
		return &problem{title: "another route serves this address", reason: fmt.Sprintf("%s fits it, so the answer would say nothing about what no route serves; "+
			"give another address in Request.Params with attack.Tail, or leave the fallback out if no request can reach it", other)}
	}
	return nil
}
