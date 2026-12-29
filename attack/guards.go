package attack

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/internal/seam"
)

// What the attacks learn from package guard: each guard on the way of a request says which rules it
// checks and what is switched off. That works only with Handler, and nothing here asks the
// application for it.

// metGuard is a guard that a request met.
type metGuard struct {
	about *seam.Guard
	hosts []string // in the patterns of the requests
	// prefixes are what a handler in front has taken off, as http.StripPrefix does. Each is the
	// beginning of a pattern of this test, such as /t/{tenant}, and not of one address.
	prefixes []string
	login    string // the same for LoginCheck, or "-": it has no placeholder, so it names one tenant
	mixed    bool   // an address differs in another way, so the names of the routes say nothing
}

// meet records the guards on the way of a request to an address of the pattern.
func (r *report) meet(p pattern, path string, met *seam.Met, login bool) {
	for _, m := range met.Guards() {
		i := slices.IndexFunc(r.guards, func(g *metGuard) bool { return g.about == m.Guard })
		if i < 0 {
			i, r.guards = len(r.guards), append(r.guards, &metGuard{about: m.Guard, login: "-"})
		}
		g := r.guards[i]
		prefix, ok := strings.CutSuffix(path, m.Path)
		if !ok || strings.HasSuffix(prefix, "/") || m.Path != "" && m.Path[0] != '/' {
			g.mixed = true
			continue
		}
		if one := p.beginning(prefix); !login {
			note(&g.prefixes, one)
		} else if g.login == "-" {
			g.login = one
		} else if g.login != one {
			g.mixed = true
		}
		note(&g.hosts, p.host)
	}
}

// beginning returns the part of the pattern that has filled this beginning of an address. Where a
// placeholder for a whole rest has filled some of it, it is the beginning itself.
func (p pattern) beginning(filled string) string {
	n := strings.Count(filled, "/") + 1
	if segs := strings.Split(p.path, "/"); n <= len(segs) {
		out := strings.Join(segs[:n], "/")
		if !strings.Contains(out, "...}") && fits(segments(out), segments(filled), false) {
			return out
		}
	}
	return filled
}

// prefix returns the beginning that all requests share. Only that of LoginCheck may be one of its tenants.
func (g *metGuard) prefix() (string, bool) {
	if len(g.prefixes) == 0 {
		return g.login, !g.mixed && g.login != "-"
	}
	all := g.prefixes[0]
	others := slices.ContainsFunc(g.prefixes, func(one string) bool { return !samePrefix(all, one) })
	return all, !g.mixed && !others && (g.login == "-" || covers(all, g.login))
}

func covers(all, one string) bool {
	return slices.EqualFunc(strings.Split(all, "/"), strings.Split(one, "/"), func(a, b string) bool {
		_, any := placeholder(a)
		return any || unescape(a) == unescape(b)
	})
}

// samePrefix does not look at the names of placeholders.
func samePrefix(a, b string) bool { return covers(a, b) && covers(b, a) }

// guardRoute is a route of a guard with its rule, under the name that it has from outside.
type guardRoute struct {
	pattern
	inside pattern // as guard names it
	prefix string
	hosts  []string // that the requests had, in their patterns
	rule   access.Rule
}

// is reports whether the pattern of a test is about this route. match compares the prefix with the
// beginning of the pattern: /{org}/x beside a guard for /admin is another route than /admin/x.
func (g guardRoute) is(p pattern, match func(all, one string) bool) bool {
	n := strings.Count(g.prefix, "/") + 1
	segs := strings.Split(p.path, "/")
	if len(segs) <= n || !match(strings.Join(segs[:n], "/"), g.prefix) {
		return false
	}
	if p.path = "/" + strings.Join(segs[n:], "/"); g.inside.host == "" { // guard does not look at it
		if !slices.Contains(g.hosts, p.host) {
			return false
		}
		p.host = ""
	}
	return g.inside.shape() == p.shape()
}

// routes returns what the guard checks, or false if nothing shows the names from outside.
func (g *metGuard) routes() ([]guardRoute, bool) {
	prefix, ok := g.prefix()
	if !ok {
		return nil, false
	}
	var out []guardRoute
	for _, key := range sortedKeys(g.about.Rules) {
		p, err := parsePattern(key)
		if err != nil {
			continue
		}
		at := guardRoute{pattern: p, inside: p, prefix: prefix, hosts: g.hosts, rule: g.about.Rules[key]}
		if p.host == "" && len(g.hosts) == 1 {
			at.host = g.hosts[0]
		}
		segs := strings.Split(prefix, "/")
		for i, seg := range segs {
			if name, ok := placeholder(seg); ok && slices.Contains(p.placeholders(), name) {
				segs[i] = "{" + name + "_before}" // a name may be there only once
			}
		}
		at.path = strings.Join(segs, "/") + p.path
		out = append(out, at)
	}
	return out, true
}

func (r *report) withoutRules() bool {
	return slices.ContainsFunc(r.guards, func(g *metGuard) bool { return g.about.Rules == nil })
}

func (r *report) withRules() bool {
	return slices.ContainsFunc(r.guards, func(g *metGuard) bool { return g.about.Rules != nil })
}

// switchedOff lists what the application has switched off, each once.
func (r *report) switchedOff() []seam.Off {
	var out []seam.Off
	for _, g := range r.guards {
		for _, o := range g.about.Offs {
			if o.Reason = oneLine(o.Reason); !slices.Contains(out, o) {
				out = append(out, o)
			}
		}
	}
	return out
}

// trusted lists the other sites that the application trusts, each once.
func (r *report) trusted() []string {
	var out []string
	for _, g := range r.guards {
		out = append(out, g.about.Origins...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// otherTimes lists the routes with another time limit than the server.
func (r *report) otherTimes() []string {
	var out []string
	for _, g := range r.guards {
		for _, one := range g.about.Times {
			note(&out, one.Route+": "+one.Limit.String())
		}
	}
	return out
}

func offInWords(o seam.Off) string {
	if o.Route == "" {
		return o.Defence + " on every route"
	}
	return o.Defence + " on " + o.Route
}

// needSnapshot is for Run. The test cannot know whether it reads the same rules as the application, and
// a list of its own that is right looks like the same one.
func (r *report) needSnapshot(spec Spec) {
	if spec.Snapshot == "" && r.withRules() {
		r.add(finding{verdict: inconclusive, coverage: true, title: "the spec is incomplete: no Snapshot", evidence: "the application checks its rules with guard.WithRules. " +
			"If this test reads the same rules, no attack notices a wrong one. A snapshot shows each change of them: set Spec.Snapshot, for example to " +
			"\"testdata/permissions.json\", and run the test again. It says how to create the file"}, "", "", 0)
	}
}

// compareRoutes looks for routes that a guard serves and Spec.Routes does not have. Nothing else
// notices them, and nothing attacks them.
func (r *runner) compareRoutes() {
	listed := r.spec.patterns()
	for _, g := range r.report.guards {
		routes, ok := g.routes()
		if !ok {
			for _, key := range sortedKeys(g.about.Rules) {
				note(&r.report.otherNames, key)
			}
			continue
		}
		var lacks []string
		for _, one := range routes {
			if !slices.ContainsFunc(listed, func(p pattern) bool { return one.is(p, samePrefix) || one.any().is(p, samePrefix) }) {
				lacks = append(lacks, one.String())
			}
		}
		if len(lacks) == 0 {
			continue
		}
		f := finding{verdict: inconclusive, coverage: true, title: fmt.Sprintf("guard serves %d routes that Routes does not have", len(lacks)), list: lacks,
			evidence: "what Routes does not have is not attacked. Add it there, with a rule. Or add it there and to LeftOut, with a reason, " +
				"for example because a router in front hides it, or because this test is only about a part of the application"}
		if len(lacks) == 1 {
			f.title = "guard serves 1 route that Routes does not have"
		}
		r.report.findings = append(r.report.findings, &f) // not with add: the same text may be about another guard
	}
}

// any is the same route for every method.
func (g guardRoute) any() guardRoute { g.method, g.inside.method = "", ""; return g }

func (s Spec) patterns() []pattern {
	var out []pattern
	for _, name := range s.Routes {
		if p, err := parsePattern(name); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// shape is the pattern without the names of its placeholders. Two with the same one serve the same
// addresses.
func (p pattern) shape() string {
	segs := strings.Split(p.path, "/")
	for i, seg := range segs {
		name, ok := placeholder(seg)
		switch {
		case ok && strings.HasSuffix(seg, "...}"), i > 0 && i == len(segs)-1 && seg == "":
			segs[i] = "{...}"
		case ok && name != "$":
			segs[i] = "{}"
		}
	}
	p.path, p.fallback = strings.Join(segs, "/"), false
	return p.String()
}

// leftRule is a rule for a route in LeftOut. guard checks it, and no attack does.
type leftRule struct {
	leftOut string // as LeftOut names it
	route   string // as the rule names it
	rule    access.Rule
}

const leftWithRule = "LeftOut names a route that has a rule"

// dropLeftRules takes the rules of routes in LeftOut away if a guard checks the same ones: guard needs
// a rule for every route, and the test may read the same list. Without a rule, no attack sends
// anything there. Any other rule stays, and is a mistake.
//
// So far, only LoginCheck was sent, and that names one tenant: /t/acme. So /t/{tenant} is accepted for
// it here, and explainLeftRules decides again.
func (r *runner) dropLeftRules() {
	registered := r.spec.registered()
	var rules map[string]access.Rule
	for _, l := range r.spec.LeftOut {
		for _, s := range l.Routes {
			p, err := parsePattern(s)
			if err != nil || !registered[p.String()] {
				continue
			}
			keys := rulesFor(p, registered, r.spec.Rules)
			if len(keys) == 0 || r.inGuard(p, registered, covers) != sameInGuard {
				continue
			}
			if rules == nil {
				rules = maps.Clone(r.spec.Rules) // it belongs to the test
			}
			for _, key := range keys {
				q, _ := parsePattern(key)
				r.report.leftRules = append(r.report.leftRules, leftRule{p.String(), q.String(), rules[key]})
				delete(rules, key)
				delete(r.links, q)
			}
		}
	}
	if rules != nil {
		r.spec.Rules = rules
	}
}

// explainLeftRules says more about a rule for a route in LeftOut, once every guard is known. Another
// guard may serve the same route, with another rule.
func (r *runner) explainLeftRules() {
	registered := r.spec.registered()
	if len(r.report.leftRules) > 0 {
		rules := maps.Clone(r.spec.Rules)
		for _, l := range r.report.leftRules {
			rules[l.route] = l.rule
		}
		r.spec.Rules = rules
	}
	r.report.leftRules = slices.DeleteFunc(r.report.leftRules, func(l leftRule) bool {
		p, _ := parsePattern(l.leftOut)
		if r.inGuard(p, registered, samePrefix) == sameInGuard {
			return false
		}
		r.report.add(finding{verdict: inconclusive, coverage: true, route: l.leftOut, title: leftWithRule,
			evidence: "guard checks a rule like this one, but no request shows that it is about this route. " +
				"Take the rule out of the Rules of this test, or name the route as LoginCheck names it, without a placeholder in front"}, "", "", 0)
		return true
	})
	for _, f := range r.report.findings {
		if f.title != leftWithRule {
			continue
		}
		p, _ := parsePattern(f.route)
		switch r.inGuard(p, registered, samePrefix) {
		case sameInGuard:
			f.evidence = "guard checks the same rule, and then it may be here. But the request for LoginCheck did not pass that guard, so this was known too late. " +
				"Set a LoginCheck that this guard serves, or take the rule out of the Rules of this test"
		case otherInGuard:
			f.title = "LeftOut names a route that has another rule in guard"
			f.evidence = "the application checks a rule that is not the one in Rules. Use the same one, or take it out of the Rules of this test"
		}
	}
}

type ruleInGuard int

const (
	notInGuard ruleInGuard = iota
	otherInGuard
	sameInGuard
)

// inGuard compares the rules of a route with those of every guard that serves it.
func (r *runner) inGuard(p pattern, registered map[string]bool, match func(all, one string) bool) ruleInGuard {
	here := map[string]string{} // by method, because all of them are about the same address
	for _, key := range rulesFor(p, registered, r.spec.Rules) {
		q, _ := parsePattern(key)
		here[q.method] = canonical(r.spec.Rules[key])
	}
	listed := r.spec.patterns()
	out := notInGuard
	for _, g := range r.report.guards {
		routes, _ := g.routes()
		there := map[string]string{}
		for _, one := range routes {
			own := slices.ContainsFunc(listed, func(q pattern) bool { return one.is(q, match) })
			if one.is(p, match) || p.method == "" && one.any().is(p, match) && !own {
				there[one.method] = canonical(one.rule)
			}
		}
		switch {
		case len(there) == 0:
		case !maps.Equal(here, there):
			return otherInGuard
		default:
			out = sameInGuard
		}
	}
	return out
}

// canonical is the same text for two rules only if everything in them is the same. The order does not
// matter.
func canonical(rule access.Rule) string {
	var grants []string
	for _, g := range rule.Grants {
		grants = append(grants, fmt.Sprintf("%q %q %q %q %v %q", g.Who, slices.Sorted(slices.Values(g.Roles)), g.Object, g.Code,
			g.WithRoles == nil, slices.Sorted(slices.Values(g.WithRoles))))
	}
	slices.Sort(grants)
	return fmt.Sprintf("%q %q %q %v", grants, slices.Sorted(slices.Values(rule.Objects)), rule.Params, rule.Reveals)
}
