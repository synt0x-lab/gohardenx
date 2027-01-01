package attack

import (
	"cmp"
	"errors"
	"io/fs"
	"slices"
	"strings"

	"github.com/synt0x-lab/gohardenx/access"
)

const snapshotAbout = "What each user can do, as gohardenx measured it. Read the difference before you commit it: each changed line is a change of permissions."

type snapshot struct {
	About   string          `json:"about"`
	Schema  int             `json:"schema"`
	Skipped []skippedCheck  `json:"skipped_checks"`
	LeftOut []leftOutRoutes `json:"left_out"`
	// Only an application with package guard has these three.
	LeftRules []uncheckedRule `json:"rules_not_checked"`
	Off       []offInGuard    `json:"switched_off_in_guard"`
	Trusted   []string        `json:"trusted_origins_in_guard"`
	Routes    []routeAccess   `json:"routes"`
}

// uncheckedRule is the rule of a route in LeftOut.
type uncheckedRule struct {
	Route string   `json:"route"`
	Rule  []string `json:"rule"`
}

type offInGuard struct {
	What   string `json:"what"`
	Reason string `json:"reason"`
}

type skippedCheck struct {
	Check  string `json:"check"`
	Reason string `json:"reason"`
}

type leftOutRoutes struct {
	Reason string   `json:"reason"`
	Routes []string `json:"routes"`
}

type routeAccess struct {
	Route    string       `json:"route"`
	Rule     []string     `json:"rule"`
	Accepted []string     `json:"accepted"` // findings
	Access   []userAccess `json:"access"`
}

// userAccess is what one actor got on one route.
type userAccess struct {
	Actor  string `json:"actor"`
	Role   string `json:"role"`
	Object string `json:"object"`
	Result string `json:"result"`
}

const (
	getsIn      = "allowed"
	refused     = "refused"
	breaksIn    = "BROKEN: gets in"
	undecidable = "unclear" // and an exception accepts that
)

// measured records what an actor got. It is only used for Spec.Snapshot.
func (r *runner) measured(pl plan, c cell, result string) {
	u := userAccess{Actor: c.name, Result: result}
	if i := slices.IndexFunc(r.spec.Actors, func(a Actor) bool { return a.Name == c.name }); i >= 0 {
		u.Role = r.spec.Actors[i].Role
	}
	if c.owner != "" && len(pl.kinds) > 0 {
		u.Object = r.relationOf(c.name, c.owner).String()
	}
	switch {
	case c.code != "":
		u.Object += ", with a wrong code"
	case pl.coded:
		u.Object += ", with the right code"
	}
	name := pl.pattern.String()
	r.report.access[name] = append(r.report.access[name], u)
}

func (r *report) useSnapshot(spec Spec, update bool, test string) {
	file, now := spec.Snapshot, r.snapshot(spec)
	var old snapshot
	err := readFile(file, &old)
	missing := errors.Is(err, fs.ErrNotExist)
	switch {
	case update && len(r.findings) > 0:
		r.aboutFile("the snapshot was not written", "the run has findings, and only a green one shows what each user can do", nil)
	case update && (err == nil || missing):
		r.store(snapshotKind, file, now.String())
	case missing:
		r.aboutFile("the snapshot does not exist", "create it with "+updateCommand(snapshotKind, test)+
			" and read it line by line: what is wrong in it stays unnoticed", nil)
	case err != nil:
		r.aboutFile("the snapshot cannot be read", file+": "+err.Error(), nil)
	case len(r.findings) > 0:
		note(&r.notCompared, file)
	default:
		r.compareSnapshot(old, now, test)
	}
}

// snapshot is the same for the same application: it holds no times, no counts and nothing
// that an answer contained.
func (r *report) snapshot(spec Spec) snapshot {
	out := snapshot{About: snapshotAbout, Schema: fileSchema}
	for _, c := range spec.NotChecked {
		out.Skipped = append(out.Skipped, skippedCheck{oneLine(c.Check), oneLine(c.Reason)})
	}
	slices.SortFunc(out.Skipped, func(a, b skippedCheck) int { return strings.Compare(a.Check, b.Check) })
	for _, l := range r.leftOut {
		out.LeftOut = append(out.LeftOut, leftOutRoutes{oneLine(l.Reason), slices.SortedFunc(slices.Values(l.Routes), byPath)})
	}
	slices.SortFunc(out.LeftOut, func(a, b leftOutRoutes) int {
		return cmp.Or(strings.Compare(a.Reason, b.Reason), slices.Compare(a.Routes, b.Routes))
	})
	for _, l := range r.leftRules {
		out.LeftRules = append(out.LeftRules, uncheckedRule{l.route, inWords(l.rule)})
	}
	slices.SortFunc(out.LeftRules, func(a, b uncheckedRule) int { return byPath(a.Route, b.Route) })
	for _, o := range r.switchedOff() {
		out.Off = append(out.Off, offInGuard{offInWords(o), o.Reason})
	}
	slices.SortFunc(out.Off, func(a, b offInGuard) int {
		return cmp.Or(strings.Compare(a.What, b.What), strings.Compare(a.Reason, b.Reason))
	})
	out.Trusted = r.trusted()
	accepted := map[string][]string{} // by route
	for _, f := range slices.Concat(r.accepted, r.inBaseline) {
		accepted[f.route] = append(accepted[f.route], cmp.Or(f.id, f.title))
	}
	rules := map[string]access.Rule{}
	for key, rule := range spec.Rules {
		if p, err := parsePattern(key); err == nil {
			rules[p.String()] = rule
		}
	}
	routes := slices.Concat(r.attacked, sortedKeys(accepted)) // one without a rule can only be accepted
	slices.SortFunc(routes, byPath)
	for _, name := range slices.Compact(routes) {
		slices.Sort(accepted[name])
		users := slices.Clone(r.access[name])
		slices.SortFunc(users, func(a, b userAccess) int {
			return cmp.Or(strings.Compare(a.Actor, b.Actor), strings.Compare(a.Object, b.Object), strings.Compare(a.Result, b.Result))
		})
		out.Routes = append(out.Routes, routeAccess{name, inWords(rules[name]), slices.Compact(accepted[name]), slices.Compact(users)})
	}
	return out
}

// byPath keeps the methods of one path together.
func byPath(a, b string) int {
	p, _ := parsePattern(a)
	q, _ := parsePattern(b)
	return cmp.Or(strings.Compare(p.withMethod("").String(), q.withMethod("").String()), strings.Compare(p.method, q.method))
}

// inWords describes a rule. All that makes it stricter or weaker is in it.
func inWords(rule access.Rule) []string {
	var out []string
	for _, g := range rule.Grants {
		switch g.Who {
		case access.WhoAnyone:
			out = append(out, "anyone")
		case access.WhoSignedIn:
			out = append(out, "every signed-in user")
		case access.WhoNobody:
			out = append(out, "nobody")
		case access.WhoRole:
			for _, role := range g.Roles {
				out = append(out, "role "+role)
			}
		case access.WhoLink:
			out = append(out, "whoever knows the code of "+g.Object)
		case access.WhoOwner:
			s := "owner of " + g.Object
			if g.WithRoles != nil {
				s += " with role " + strings.Join(slices.Sorted(slices.Values(g.WithRoles)), " or ")
			}
			out = append(out, s)
		}
	}
	slices.Sort(out)
	for _, kind := range rule.Objects {
		if !slices.ContainsFunc(rule.Grants, func(g access.Grant) bool { return g.Object == kind }) {
			out = append(out, "works on "+kind)
		}
	}
	for _, name := range sortedKeys(rule.Params) {
		out = append(out, "{"+name+"} is "+rule.Params[name].Key+" of "+rule.Params[name].Object)
	}
	if rule.Reveals {
		out = append(out, "others may learn that the object exists")
	}
	return slices.Compact(out)
}

func (s snapshot) String() string {
	var skipped, left, routes []string
	for _, k := range s.Skipped {
		skipped = append(skipped, object(field("check", k.Check), field("reason", k.Reason)))
	}
	for _, l := range s.LeftOut {
		names := make([]string, len(l.Routes))
		for i, name := range l.Routes {
			names[i] = inJSON(name)
		}
		left = append(left, object(field("reason", l.Reason), `"routes": `+lines("    ", names)))
	}
	for _, a := range s.Routes {
		users := make([]string, len(a.Access))
		for i, u := range a.Access {
			users[i] = object(field("actor", u.Actor), field("role", u.Role), field("object", u.Object), field("result", u.Result))
		}
		routes = append(routes, object(field("route", a.Route), field("rule", a.Rule), field("accepted", a.Accepted), `"access": `+lines("    ", users)))
	}
	guard := ""
	if len(s.LeftRules) > 0 {
		var rules []string
		for _, l := range s.LeftRules {
			rules = append(rules, object(field("route", l.Route), field("rule", l.Rule)))
		}
		guard += ",\n  \"rules_not_checked\": " + lines("  ", rules)
	}
	if len(s.Off) > 0 {
		var offs []string
		for _, o := range s.Off {
			offs = append(offs, object(field("what", o.What), field("reason", o.Reason)))
		}
		guard += ",\n  \"switched_off_in_guard\": " + lines("  ", offs)
	}
	if len(s.Trusted) > 0 {
		var origins []string
		for _, o := range s.Trusted {
			origins = append(origins, inJSON(o))
		}
		guard += ",\n  \"trusted_origins_in_guard\": " + lines("  ", origins)
	}
	return "{\n  \"about\": " + inJSON(s.About) + ",\n  \"schema\": 1,\n  \"skipped_checks\": " + lines("  ", skipped) +
		",\n  \"left_out\": " + lines("  ", left) + guard + ",\n  \"routes\": " + lines("  ", routes) + "\n}\n"
}

// facts lists what the snapshot says about each route, and about all of them under "".
func (s snapshot) facts() map[string][]fact {
	out := map[string][]fact{}
	add := func(route, what, value string) { out[route] = append(out[route], fact{what, value}) }
	for _, k := range s.Skipped {
		add("", "skipped check "+k.Check, k.Reason)
	}
	for _, l := range s.LeftOut {
		for _, name := range l.Routes {
			add(name, "left out", l.Reason)
		}
	}
	for _, l := range s.LeftRules {
		for _, x := range l.Rule {
			add(l.Route, "rule that no attack checked: "+x, "")
		}
	}
	for _, o := range s.Off {
		add(offFacts, o.What, o.Reason)
	}
	for _, o := range s.Trusted {
		add(trustFacts, o, "")
	}
	for _, a := range s.Routes {
		add(a.Route, "attacked", "")
		for _, x := range a.Rule {
			add(a.Route, "rule: "+x, "")
		}
		for _, x := range a.Accepted {
			add(a.Route, acceptedFact(x), "")
		}
		for _, u := range a.Access {
			who := u.Actor
			if u.Role != "" {
				who += " (" + u.Role + ")"
			}
			if u.Object != "" {
				who += ", " + u.Object
			}
			add(a.Route, who, u.Result)
		}
	}
	return out
}

// These stand in place of a route for what guard says. No route has such a name.
const (
	offFacts   = "guard"
	trustFacts = "guard trusts"
)

type fact struct{ what, value string }

func (f fact) String() string {
	if f.value == "" {
		return fromFile(f.what)
	}
	return fromFile(f.what) + ": " + fromFile(f.value)
}

func acceptedFact(finding string) string { return "accepted: " + finding }

// renamedVisitor reports whether a route has visitorGetsIn as something accepted only because the visitor
// had another ID before, which the old snapshot has.
func (r *report) renamedVisitor(route string, before, come []fact) bool {
	return slices.Contains(come, fact{acceptedFact(visitorGetsIn), ""}) &&
		slices.ContainsFunc(slices.Concat(r.accepted, r.inBaseline), func(f *finding) bool {
			return f.route == route && f.before != "" && slices.Contains(before, fact{acceptedFact(f.before), ""})
		})
}

func (r *report) compareSnapshot(old, now snapshot, test string) {
	wanted := "if this is wanted, run " + updateCommand(snapshotKind, test) + " and commit the change"
	reason := wanted
	differ := func(route, title string, list []string) {
		r.add(finding{verdict: inconclusive, coverage: true, route: fromFile(route), title: title, evidence: reason, list: list}, "", "", 0)
	}
	before, after := old.facts(), now.facts()
	routes := slices.Concat(sortedKeys(before), sortedKeys(after))
	slices.Sort(routes)
	for _, route := range slices.Compact(routes) {
		reason = wanted
		gone, come := without(before[route], after[route]), without(after[route], before[route])
		var list []string
		for _, f := range gone {
			i := slices.IndexFunc(come, func(g fact) bool { return g.what == f.what })
			if i < 0 {
				list = append(list, "- "+f.String())
				continue
			}
			list = append(list, "! "+f.String()+" -> "+fromFile(come[i].value))
			come = slices.Delete(come, i, i+1)
		}
		for _, f := range come {
			list = append(list, "+ "+f.String())
		}
		switch {
		case len(list) == 0:
		case route == "":
			differ("", "NotChecked differs from the snapshot", list)
		case route == offFacts:
			differ("", "what is switched off in guard differs from the snapshot", list)
		case route == trustFacts:
			differ("", "the trusted origins in guard differ from the snapshot", list)
		case before[route] == nil:
			differ(route, "the snapshot does not have this route", list)
		case after[route] == nil:
			differ(route, "the snapshot has a route that is gone", nil)
		default:
			if r.renamedVisitor(route, before[route], come) {
				reason += ". " + acceptedFact(visitorGetsIn) + " is here only because of the new version: since " + visitorSince +
					", a visitor without a login has this ID, and no longer that of the others"
			}
			differ(route, "the permissions differ from the snapshot", list)
		}
	}
	// Whatever else is another text, such as something that is there twice.
	if old.About, old.Schema = now.About, now.Schema; len(r.findings) == 0 && old.String() != now.String() {
		differ("", "the snapshot was changed by hand or written by another version", nil)
	}
}
