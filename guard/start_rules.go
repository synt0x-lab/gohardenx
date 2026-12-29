package guard

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/internal/seam"
	"github.com/synt0x-lab/gohardenx/route"
)

// owns is a function of Owns.
type owns = func(ctx context.Context, u User, params map[string]string) (bool, error)

// pattern is a route as ServeMux reads it.
type pattern struct{ method, address string } // with the host

func parsePattern(s string) pattern {
	if i := strings.IndexAny(s, " \t"); i >= 0 {
		return pattern{s[:i], strings.TrimLeft(s[i:], " \t")}
	}
	return pattern{"", s}
}

func (p pattern) String() string { return strings.TrimPrefix(p.method+" "+p.address, " ") }

// placeholders are the names in the address, without {$}.
func (p pattern) placeholders() []string {
	var out []string
	for part := range strings.SplitSeq(p.address, "/") {
		if name, ok := strings.CutPrefix(part, "{"); ok && part != "{$}" {
			out = append(out, strings.TrimSuffix(strings.TrimSuffix(name, "}"), "..."))
		}
	}
	return out
}

// shape is the address without the names of its placeholders: two patterns with the same one fit the
// same addresses.
func (p pattern) shape() string {
	parts := strings.Split(p.address, "/")
	for i, part := range parts {
		switch {
		case i > 0 && i == len(parts)-1 && part == "" || strings.HasSuffix(part, "...}"):
			parts[i] = "{...}"
		case strings.HasPrefix(part, "{") && part != "{$}":
			parts[i] = "{}"
		}
	}
	return strings.Join(parts, "/")
}

// table is every route with the gate for each method that has a rule.
type table struct {
	entries []*guarded
	gates   map[pattern]*gate
}

// newTable joins routes and rules. add gets what is wrong on a route.
func newTable(taken []seam.Route, rules access.Rules, add func(string, ...any)) *table {
	t := &table{gates: map[pattern]*gate{}}
	byRoute := map[pattern]*guarded{}
	specific := map[pattern]pattern{} // routes with a method, by method and shape
	for _, one := range taken {
		p := parsePattern(one.Pattern)
		e := &guarded{pattern: one.Pattern, next: one.Handler, gates: map[string]*gate{}}
		t.entries = append(t.entries, e)
		byRoute[p] = e
		if p.method != "" {
			specific[pattern{p.method, p.shape()}] = p
		}
		switch one.Handler.(type) {
		case *http.ServeMux, *route.Mux:
			add("%s: the handler is a mux of its own, whose routes have no rules; register them on this one", p)
		}
	}
	for _, key := range slices.Sorted(maps.Keys(rules)) {
		p := parsePattern(key)
		if p.method == "" {
			add("%s: the rule names no method; write one rule for each, such as %q", key, "GET "+key)
			continue
		}
		if t.gates[p] != nil {
			add("%s: there are two rules for it", p)
			continue
		}
		e := byRoute[p]
		if e == nil {
			e = byRoute[pattern{"", p.address}]
			// Requests with this method go to the route that names it, and never here.
			other, taken := specific[pattern{p.method, p.shape()}]
			if !taken && p.method == http.MethodHead {
				other, taken = specific[pattern{http.MethodGet, p.shape()}]
			}
			if e != nil && taken {
				add("%s: the rule would never be used, because the route %s serves these requests", p, other)
				e.gates[p.method] = &gate{pattern: p} // one mistake is enough
				continue
			}
		}
		if e == nil {
			add("%s: the rule has no route", p)
			continue
		}
		t.gates[p] = &gate{pattern: p, rule: rules[key]}
		e.gates[p.method] = t.gates[p]
	}
	for _, e := range t.entries {
		p := parsePattern(e.pattern)
		if len(e.gates) == 0 {
			if p.method == "" {
				add("%s: no rule says who may use it; it serves every method, so write one rule for each, such as %q", p, "GET "+p.address)
			} else {
				add("%s: no rule says who may use it", p)
			}
		}
		var methods []string
		for m := range e.gates {
			methods = append(methods, m)
		}
		if p.method == "" { // the only kind of route that refuses a method itself
			for s := range specific {
				if s.address == p.shape() {
					methods = append(methods, s.method)
				}
			}
		}
		if slices.Contains(methods, http.MethodGet) {
			methods = append(methods, http.MethodHead)
		}
		slices.Sort(methods)
		e.allow = strings.Join(slices.Compact(methods), ", ")
	}
	return t
}

func (t *table) sorted() []*gate {
	return slices.SortedFunc(maps.Values(t.gates), func(a, b *gate) int { return cmp.Compare(a.pattern.String(), b.pattern.String()) })
}

// place finds the route of an entry in Off, MaxBodyOn or TimeOn.
func (t *table) place(route string) (method, address, why string) {
	p := parsePattern(route)
	switch {
	case p.method == "":
		return "", "", "a route needs a method, as in Rules"
	case t.gates[p] == nil:
		return "", "", "Rules has no such route"
	}
	return p.method, p.address, ""
}

// gate returns nil without rules.
func (t *table) gate(method, address string) *gate {
	if t == nil {
		return nil
	}
	return t.gates[pattern{method, address}]
}

// limits reads a field with a limit for each route into its place in the gate.
func (t *table) limits(field, what string, on map[string]int64, place func(*gate) *int64, add func(string, ...any)) {
	for _, route := range slices.Sorted(maps.Keys(on)) {
		if on[route] <= 0 {
			add("%s %q: the %s must be more than 0", field, route, what)
		}
		m, address, why := t.place(route)
		if why != "" {
			add("%s %q: %s", field, route, why)
			continue
		}
		at := place(t.gates[pattern{m, address}])
		if *at != 0 {
			add("%s %q: it is there twice", field, route)
		}
		*at = on[route]
	}
}

// compile reads a rule. Everything that it does not know is a mistake: a part that nobody checks would
// let somebody in.
func (g *gate) compile(c Config, handlerOwner, handlerLink bool, add func(string, ...any)) {
	wrong := func(format string, args ...any) {
		add("%s: %s", g.pattern, fmt.Sprintf(format, args...))
	}
	rule := g.rule
	if len(rule.Grants) == 0 {
		wrong("the rule is empty, so it lets nobody in; if that is right, use access.Nobody")
		return
	}
	if slices.ContainsFunc(rule.Grants, func(a access.Grant) bool { return a.Who == access.WhoNobody }) {
		if a := rule.Grants[0]; len(rule.Grants) > 1 || a.Roles != nil || a.Object != "" || a.Code != "" || a.WithRoles != nil ||
			len(rule.Objects) > 0 || len(rule.Params) > 0 || rule.Reveals {
			wrong("Nobody is combined with something else")
		}
		g.nobody = true
		return
	}

	var links []access.Grant
	var own string // the kind of the owner's object
	roles := func(list []string, name string) {
		if len(list) == 0 {
			wrong("%s names no role", name)
		}
		for _, role := range list {
			if role == "" {
				wrong("%s has an empty role", name)
			} else if !slices.Contains(c.Roles, role) && !slices.Contains(c.Limited, role) {
				wrong("the role %q is neither in Roles nor in Limited", role)
			}
		}
	}
	limited := ""
	if len(c.Limited) > 0 {
		limited = "also lets the limited role " + quoted(c.Limited) + " in; name the roles"
	}
	for _, a := range rule.Grants {
		if a.WithRoles != nil && a.Who != access.WhoOwner {
			wrong("WithRole is used without Owner")
		}
		if a.Roles != nil && a.Who != access.WhoRole || a.Object != "" && a.Who != access.WhoOwner && a.Who != access.WhoLink ||
			a.Code != "" && a.Who != access.WhoLink {
			wrong("a grant for %q has a field that does not belong to it", a.Who)
		}
		switch a.Who {
		case access.WhoAnyone:
			g.anyone = true
		case access.WhoSignedIn:
			g.signedIn = true
		case access.WhoRole:
			roles(a.Roles, "Roles")
			g.roles = append(g.roles, a.Roles...)
		case access.WhoOwner:
			if a.WithRoles != nil {
				roles(a.WithRoles, "WithRole")
			}
			g.owners = append(g.owners, slices.Clone(a.WithRoles))
			own = a.Object
			if a.Object == "" || len(rule.Objects) != 1 || rule.Objects[0] != a.Object {
				wrong("a rule with Owner must be about exactly one kind of object; name others with Param")
			}
		case access.WhoLink:
			links = append(links, a)
		default:
			wrong("the grant %q is unknown", a.Who)
		}
	}

	if len(links) > 0 {
		a := links[0]
		switch {
		case g.anyone:
			wrong("Public is combined with Link, so the code protects nothing")
		case strings.TrimSpace(a.Code) == "":
			wrong("Link names no code")
		case slices.ContainsFunc(links, func(b access.Grant) bool { return b.Object != a.Object || b.Code != a.Code }):
			wrong("the rule has two different codes")
		case a.Object == "" || len(rule.Objects) != 1 || rule.Objects[0] != a.Object:
			wrong("a rule with Link must be about exactly one kind of object; name others with Param")
		}
		if !handlerLink {
			wrong("guard cannot check the code of a Link; do it in the handler, and say so with Off \"link\" on this route")
		}
		g.handler = len(rule.Grants) > len(links)
		g.anyone = !g.handler
	}
	if !g.anyone && limited != "" && !g.handler {
		if g.signedIn {
			wrong("SignedIn %s with Roles", limited)
		}
		if slices.ContainsFunc(g.owners, func(list []string) bool { return list == nil }) {
			wrong("Owner %s with WithRole", limited)
		}
	}
	for _, k := range rule.Objects {
		if k == "" {
			wrong("a kind of object has no name")
		}
	}
	for name, ref := range rule.Params {
		if ref.Object == "" || ref.Key == "" {
			wrong("Param %q needs an object and a key", name)
		}
	}
	if handlerOwner && len(g.owners) == 0 {
		wrong("Off \"owner\" has no effect, because the rule has no Owner")
	}
	if handlerLink && len(links) == 0 {
		wrong("Off \"link\" has no effect, because the rule has no Link")
	}
	if handlerOwner && len(links) > 0 {
		wrong("Off \"owner\" has no effect, because the handler checks the whole rule of a Link")
	}
	if len(g.owners) > 0 && !g.anyone && !g.handler && !handlerOwner {
		g.bind(own, c.Owns, wrong)
	}
}

// bind says which values of the address belong to which object.
func (g *gate) bind(own string, all Owns, wrong func(string, ...any)) {
	names := g.pattern.placeholders()
	for _, name := range slices.Sorted(maps.Keys(g.rule.Params)) {
		if !slices.Contains(names, name) {
			wrong("Param names %q, and the address has no such placeholder, so guard cannot see that object; "+
				"check it in the handler, and say so with Off \"owner\" on this route", name)
		}
	}
	keys := map[string]map[string]string{} // kind, key, placeholder
	for _, name := range names {
		ref, ok := g.rule.Params[name]
		if !ok {
			ref = access.ParamRef{Object: own, Key: name}
		}
		if keys[ref.Object] == nil {
			keys[ref.Object] = map[string]string{}
		}
		if other := keys[ref.Object][ref.Key]; other != "" {
			wrong("the placeholders %q and %q are both the value %q of %q", other, name, ref.Key, ref.Object)
		}
		keys[ref.Object][ref.Key] = name
	}
	if keys[own] == nil {
		if strings.HasSuffix(g.pattern.address, "/") {
			wrong("the rest of the address has no name, so guard cannot tell whose object it is; write %q", g.pattern.String()+"{path...}")
		} else {
			wrong("the address does not say which %q it is about; check the owner in the handler, and say so with Off \"owner\" on this route", own)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(keys)) {
		f := all[name]
		if f == nil {
			wrong("Owns has no function for %q", name)
		}
		g.kinds = append(g.kinds, kind{name, f, keys[name]})
	}
}

func quoted(list []string) string {
	out := make([]string, len(list))
	for i, s := range list {
		out[i] = strconv.Quote(s)
	}
	return strings.Join(out, " or ")
}

// wrong checks what is not about one route. broken says that a rule has a mistake already.
func (c Config) wrong(t *table, broken bool, add func(string, ...any)) {
	seen := map[string]bool{}
	for _, role := range slices.Concat(c.Roles, c.Limited) {
		if role == "" {
			add("Roles or Limited has an empty role")
		} else if seen[role] {
			add("Roles and Limited: %q is there twice", role)
		}
		seen[role] = true
	}
	used, asks := map[string]bool{}, false
	for _, g := range t.gates {
		asks = asks || !g.nobody && !g.anyone
		for _, k := range g.kinds {
			used[k.name] = true
		}
	}
	if broken { // then a kind may only seem unused
		for _, rule := range c.Rules {
			for _, a := range rule.Grants {
				used[a.Object] = true
			}
			for _, ref := range rule.Params {
				used[ref.Object] = true
			}
		}
	}
	if asks && c.User == nil {
		add("User is missing, and the rules need to know who sent a request")
	}
	for _, name := range slices.Sorted(maps.Keys(c.Owns)) {
		if !used[name] {
			add("Owns has a function for %q, and no rule asks for it", name)
		}
	}
}

// clone copies a rule for the test, because the application may change its own.
func clone(r access.Rule) access.Rule {
	r.Grants, r.Objects, r.Params = slices.Clone(r.Grants), slices.Clone(r.Objects), maps.Clone(r.Params)
	for i, g := range r.Grants {
		r.Grants[i].Roles, r.Grants[i].WithRoles = slices.Clone(g.Roles), slices.Clone(g.WithRoles)
	}
	return r
}
