package guard

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/synt0x-lab/gohardenx/internal/seam"
)

const defences = "headers, cache, csrf and body"

func known(defence string) bool {
	return slices.Contains([]string{headers, cache, csrf, body}, defence)
}

func startError(wrong []string) error {
	count := "1 mistake"
	if len(wrong) > 1 {
		count = fmt.Sprintf("%d mistakes", len(wrong))
	}
	return errors.New("guard: the application cannot start, " + count + ":\n  " + strings.Join(wrong, "\n  "))
}

// build returns a handler without the one behind it, and everything that is wrong. If something is
// wrong, the handler must not be used. With rules, routes says what stands for a route in MaxBodyOn and
// Off, and reads both. Without, it is nil.
func (b Basics) build(routes *table) (g *handler, wrong []string) {
	add := func(format string, args ...any) { wrong = append(wrong, fmt.Sprintf(format, args...)) }
	g = &handler{
		policy: defaultPolicy, sites: http.NewCrossOriginProtection(), maxBody: defaultMaxBody, refuse: refuse,
		offEverywhere: map[string]bool{}, offOn: map[place]bool{}, about: &seam.Guard{},
	}
	if b.CSP != "" {
		g.policy = b.CSP
		if why := wrongPolicy(b.CSP); why != "" {
			add("CSP: %s", why)
		}
	}
	switch {
	case b.HSTS < 0:
		add("HSTS is negative")
	case b.HSTS > 0 && b.HSTS < time.Second:
		add("HSTS is less than a second, and that would switch it off in browsers")
	case b.HSTS > 0:
		g.hsts = fmt.Sprintf("max-age=%d", b.HSTS/time.Second)
	}
	switch {
	case b.MaxBody < 0:
		add("MaxBody is negative")
	case b.MaxBody > 0:
		g.maxBody = b.MaxBody
	}
	if b.Refuse != nil {
		g.refuse = b.Refuse
	}
	if routes == nil {
		g.limits = limits(b.MaxBodyOn, add)
	} else {
		routes.limits(b.MaxBodyOn, add)
	}
	g.switchOff(b, routes, add)
	return g, wrong
}

var directive = regexp.MustCompile(`^[A-Za-z0-9-]+([ \t]+[!-~]+)*$`)

// wrongPolicy says why a browser would not read the policy as it was meant. It does not know which
// directives there are.
func wrongPolicy(policy string) string {
	if strings.Contains(policy, ",") {
		return "a comma begins a second policy; separate the parts with semicolons"
	}
	seen := map[string]bool{}
	for part := range strings.SplitSeq(policy, ";") {
		part = strings.Trim(part, " \t")
		if part == "" {
			continue
		}
		if !directive.MatchString(part) {
			return fmt.Sprintf("%q is not a directive with its values", part)
		}
		name, _, _ := strings.Cut(strings.ToLower(strings.ReplaceAll(part, "\t", " ")), " ")
		if seen[name] {
			return name + " is there twice, and browsers read only the first one"
		}
		seen[name] = true
	}
	if len(seen) == 0 {
		return "it says nothing"
	}
	return ""
}

var (
	method = regexp.MustCompile(`^[A-Z][A-Z-]*$`)
	holder = regexp.MustCompile(`^\{[\pL_][\pL\pN_]*\}$`)
)

// limits returns nil if there are none.
func limits(on map[string]int64, add func(string, ...any)) *http.ServeMux {
	if len(on) == 0 {
		return nil
	}
	mux := http.NewServeMux()
	for _, route := range slices.Sorted(maps.Keys(on)) {
		if on[route] <= 0 {
			add("MaxBodyOn %q: the limit must be more than 0", route)
		}
		m, address, why := parseRoute(route)
		if why == "" {
			why = wrongPattern(address)
		}
		switch {
		case why != "":
			add("MaxBodyOn %q: %s", route, why)
		case !register(http.NewServeMux(), m+" "+address, limit(on[route])):
			add("MaxBodyOn %q: this is not a pattern of http.ServeMux", route)
		case !register(mux, m+" "+address, limit(on[route])):
			add("MaxBodyOn %q: it fits some of the same addresses as another route here, and neither is more exact", route)
		}
	}
	return mux
}

// register reports whether the pattern can be in the mux. ServeMux has no other way to ask.
func register(mux *http.ServeMux, pattern string, h http.Handler) (ok bool) {
	defer func() { ok = recover() == nil }()
	mux.Handle(pattern, h)
	return true
}

// wrongPattern allows a placeholder only for a whole part of the address.
func wrongPattern(address string) string {
	parts := strings.Split(address, "/")
	for i, part := range parts {
		if holder.MatchString(part) {
			parts[i] = "x"
		} else if strings.ContainsAny(part, "{}") {
			return "a placeholder must be like {id}, and stand for one part of the address"
		}
	}
	return wrongAddress(strings.Join(parts, "/"))
}

func parseRoute(route string) (m, address, why string) {
	m, address, ok := strings.Cut(route, " ")
	if !ok || !method.MatchString(m) || !strings.HasPrefix(address, "/") {
		return "", "", `a route needs a method and an address, such as "POST /upload"`
	}
	return m, address, ""
}

// wrongAddress says why no request has exactly this address, or nothing.
func wrongAddress(address string) string {
	if strings.HasSuffix(address, "/") {
		return "the address must not end with a slash"
	}
	if strings.ContainsAny(address, "{}") {
		return "the address must be exact, without a placeholder"
	}
	if strings.ContainsAny(address, "?#") {
		return "the address must have no query"
	}
	if path.Clean(address) != address {
		return "the address must have no empty part, and no . or .."
	}
	u, err := url.ParseRequestURI(address)
	if err != nil {
		return "the address is not valid"
	}
	if sent := u.EscapedPath(); sent != address {
		return "write the address as a browser sends it: " + sent
	}
	return ""
}

// switchOff reads b.Off. An entry without an effect is a mistake too: somebody relies on it.
func (g *handler) switchOff(b Basics, routes *table, add func(string, ...any)) {
	everywhere := map[string]bool{}
	for _, o := range b.Off {
		everywhere[o.Defence] = everywhere[o.Defence] || o.Route == ""
	}
	seen := map[Off]bool{}
	for _, o := range b.Off {
		name := fmt.Sprintf("Off %q", o.Defence)
		if o.Route != "" {
			name += fmt.Sprintf(" on %q", o.Route)
		}
		wrong := func(why string) { add("%s: %s", name, why) }
		if strings.TrimSpace(o.Reason) == "" {
			wrong("the Reason is missing")
		}
		switch {
		case routes != nil && (o.Defence == "owner" || o.Defence == "link"):
			if o.Route == "" {
				wrong("it needs a Route; everywhere it cannot be switched off")
				continue
			}
		case routes != nil && (o.Defence == "roles" || o.Defence == "sign-in"):
			wrong("it cannot be switched off; a page that everybody may open has the rule access.Public")
			continue
		case slices.Contains([]string{"owner", "link", "roles", "sign-in"}, o.Defence):
			wrong("WithoutRules checks no permissions, so there is nothing to switch off")
			continue
		case !known(o.Defence):
			names := defences
			if routes != nil {
				names = "headers, cache, csrf, body, owner and link"
			}
			wrong("there is no such defence; there are " + names)
			continue
		}
		same := Off{Defence: o.Defence, Route: o.Route}
		if seen[same] {
			wrong("it is there twice")
			continue
		}
		seen[same] = true
		g.about.Offs = append(g.about.Offs, seam.Off(o))
		if o.Route == "" {
			g.offEverywhere[o.Defence] = true
			continue
		}
		var m, address, why string
		if routes != nil {
			m, address, why = routes.place(o.Route)
		} else if m, address, why = parseRoute(o.Route); why == "" {
			why = wrongAddress(address)
		}
		_, limited := b.MaxBodyOn[o.Route]
		if g := routes.gate(m, address); g != nil {
			limited = g.most != 0
		}
		at := place{o.Defence, m, address}
		switch {
		case why != "":
			wrong(why)
		case g.offOn[at]:
			wrong("it is there twice")
		case everywhere[o.Defence]:
			wrong("it is switched off everywhere already")
		case o.Defence == csrf && slices.Contains([]string{"GET", "HEAD", "OPTIONS"}, m):
			wrong("the check lets every " + m + " pass anyway")
		case o.Defence == body && limited:
			wrong("MaxBodyOn has a limit for the same route")
		}
		g.offOn[at] = true
	}
	if everywhere[headers] && (b.CSP != "" || b.HSTS != 0) {
		add("CSP and HSTS have no effect, because Off switches the headers off everywhere")
	}
	if everywhere[body] && (b.MaxBody != 0 || len(b.MaxBodyOn) > 0) {
		add("MaxBody and MaxBodyOn have no effect, because Off switches the limit off everywhere")
	}
}
