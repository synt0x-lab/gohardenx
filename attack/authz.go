package attack

import (
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/synt0x-lab/gohardenx/access"
)

// cell is one actor on one route, with an object of one owner.
type cell struct {
	name    string // of the actor
	owner   string // the user the object belongs to, if the route has one
	allowed bool
	owns    bool         // allowed as the owner
	foreign bool         // refused because the object belongs to somebody else
	own     bool         // refused although the object is the user's own
	mix     *mix         // the actor puts an own ID next to one of the owner
	forged  *forged      // the request comes from another site
	link    bool         // a GET that a link on any page can send
	named   *naming      // sent with another method
	large   *largeBody   // in place of the body
	host    *foreignHost // in place of the right one
	as      attackKind   // of a request that does not ask who may use the route

	invented *invented // the session cookie of a visitor
	overdue  *session  // a login that must have ended

	code      wrongCode // in place of the right one
	scrambled bool      // made from a code that belongs to nothing
}

// attackKind tells the requests of attacks from each other. Those of actors who may use the
// route have none.
type attackKind string

const (
	onAccess   attackKind = "access"
	withMix    attackKind = "mixed"
	fromForged attackKind = "forged"
	fromLink   attackKind = "link"
	onList     attackKind = "list"

	// These are new in v0.2. An actor who may use the route sends them, except for onMethod.
	onCORS           attackKind = "cors"
	onRedirect       attackKind = "redirect"
	signedInOnPublic attackKind = "signed in"
	onMethod         attackKind = "method"
	onMethodForged   attackKind = "method, forged"
	onExtra          attackKind = "extra"
	onLargeBody      attackKind = "large body"
	onHost           attackKind = "foreign host"
	forComparison    attackKind = "comparison" // it proves nothing by itself

	// These are new in v0.3. The second one is what an attack on logins needs besides. The last one
	// is only sent for rules that are new as well.
	onSession     attackKind = "session"
	besideSession attackKind = "beside a session"
	withCode      attackKind = "wrong code"

	// This one is new in v0.8.
	onInvented attackKind = "invented session"

	// This one is new in v0.9. Actors who may use the route send it.
	inRace attackKind = "at the same moment"
)

// isNew reports whether the kind is new since v0.2. The answers to such requests are no ordinary
// ones, so the older checks do not look at them.
func (k attackKind) isNew() bool {
	return k == onMethod || k == onSession || k == onInvented || k.byAllowed()
}

// byAllowed reports whether an actor who may use the route sends such requests, or whether
// they are no attack. They say nothing about who is refused.
func (k attackKind) byAllowed() bool {
	return slices.Contains([]attackKind{onCORS, onRedirect, signedInOnPublic, onMethodForged, onExtra, onLargeBody, onHost, forComparison, besideSession, inRace}, k)
}

func (c cell) kind() attackKind {
	switch {
	case c.as != "":
		return c.as
	case c.forged != nil && c.forged.cors:
		return onCORS
	case c.forged != nil:
		return fromForged
	case c.mix != nil:
		return withMix
	case c.link:
		return fromLink
	case c.code != "":
		return withCode
	case !c.allowed:
		return onAccess
	}
	return ""
}

// mix takes the first values of the request from one user and the rest from the
// other.
type mix struct {
	first    int
	ownFirst bool
	own      string   // the owner of the own object
	swap     *besides // in place of first and ownFirst
}

type plan struct {
	fresh   Params // what New of a Race returned; on the page with the CSRF token, it counts more than Request.Params
	pattern pattern
	rule    access.Rule
	request Request
	primary string          // the kind whose marker is looked for
	kinds   []string        // every kind to create
	owned   bool            // some grant depends on the owner
	nobody  bool            // the rule is access.Nobody
	cells   []cell          // the allowed ones first
	owners  []string        // the users who can own an object of every kind
	strange []string        // actors whose CSRF token may not be their own
	filled  map[string]bool // the keys that the object of the rule fills, for mixed IDs

	link  *linked // if the rule has a Link; rule is then without it
	coded bool    // the request holds the code
	alone bool    // and there is none without it
}

// plan works out who is attacked how, or why the rule cannot be tested.
func (r *runner) plan(p pattern, rule access.Rule) (plan, *problem) {
	pl := plan{pattern: p, rule: rule}
	pl.request = r.requestFor(p)
	fail := func(title, reason string) (plan, *problem) { return pl, &problem{title: title, reason: reason} }
	if pl.request.Body.err != nil {
		return fail("the request body cannot be built", "the value given to attack.JSON cannot be encoded")
	}
	if strings.Contains(pl.request.Shows, Marker) {
		return fail("Shows cannot contain the marker", "a response may simply repeat the request")
	}

	if prob := pl.request.invalid(); prob != nil {
		return pl, prob
	}
	if prob := r.invalidToken(pl.request); prob != nil {
		return pl, prob
	}
	if prob := pl.invalidLimits(); prob != nil {
		return pl, prob
	}

	if nobody, alone := forNobody(rule); nobody {
		if !alone {
			return fail("Nobody is combined with something else", "access.Nobody stands alone in a rule, without On, Param, AnyOf or RevealsExistence")
		}
		for _, a := range r.spec.Actors {
			pl.cells = append(pl.cells, cell{name: a.Name})
		}
		pl.nobody, pl.cells = true, append(pl.cells, cell{name: Anonymous})
		return pl, nil
	}

	if prob := pl.takeLink(); prob != nil {
		return pl, prob
	}
	rule = pl.rule
	public, signedIn := false, false
	var ownerRoles [][]string // one list for each grant to an owner; nil is any role
	var roles []string
	for _, g := range rule.Grants {
		if g.WithRoles != nil && g.Who != access.WhoOwner {
			return fail("WithRole is used without Owner", "it narrows access.Owner only; put it on that branch inside AnyOf")
		}
		if g.WithRoles != nil && len(g.WithRoles) == 0 {
			return fail("WithRole names no role", "it would let nobody in")
		}
		switch g.Who {
		case access.WhoAnyone:
			public = true
		case access.WhoSignedIn:
			signedIn = true
		case access.WhoRole:
			roles = append(roles, g.Roles...)
		case access.WhoOwner:
			pl.owned = true
			ownerRoles = append(ownerRoles, g.WithRoles)
			if len(rule.Objects) != 1 || rule.Objects[0] != g.Object {
				return fail("the rule is ambiguous", "a rule with an owner must work on exactly that kind of object; name others with Param")
			}
		default:
			return fail("the rule has an unknown grant", "this version cannot test it")
		}
	}
	for _, role := range roles {
		if !slices.ContainsFunc(r.spec.Actors, func(a Actor) bool { return a.Role == role }) {
			return fail("nobody has the role "+role, "the rule names it, but no actor has it, so that part is untested")
		}
	}

	if len(rule.Objects) == 1 {
		pl.primary = rule.Objects[0]
	}
	pl.kinds = slices.Clone(rule.Objects)
	for _, name := range sortedKeys(rule.Params) {
		if k := rule.Params[name].Object; !slices.Contains(pl.kinds, k) {
			pl.kinds = append(pl.kinds, k)
		}
	}
	for _, k := range pl.kinds {
		if _, ok := r.spec.Objects[k]; !ok {
			return fail("the rule names an unknown object", "Objects has no entry for "+k)
		}
	}
	owners := r.users
	if len(pl.kinds) > 0 {
		owners = slices.DeleteFunc(slices.Clone(r.ownersOf(pl.kinds[0])), func(n string) bool {
			return slices.ContainsFunc(pl.kinds, func(k string) bool { return r.partner("", n, k) == "" })
		})
	}
	if len(pl.kinds) > 0 && len(owners) == 0 {
		return fail("nobody can own the object", "no actor is an owner of every kind that the route needs")
	}
	for _, list := range ownerRoles {
		for _, role := range list {
			if !slices.ContainsFunc(r.spec.Actors, func(a Actor) bool { return a.Role == role && r.ownsOneOf(a.Name, owners) }) {
				return fail("no owner has the role "+role, "WithRole names it, but no actor who can own the object has it, so that part is untested")
			}
		}
	}
	ownerMay := func(a Actor) bool {
		return slices.ContainsFunc(ownerRoles, func(list []string) bool {
			return list == nil || a.Role != "" && slices.Contains(list, a.Role)
		})
	}
	pl.owners = owners
	somebodyElse := func(actor string) string { return r.somebodyElse(pl, actor) }

	if public {
		pl.cells = []cell{{name: Anonymous, owner: somebodyElse(""), allowed: true}}
		return pl, nil
	}
	var allowed, refused []cell
	for _, a := range r.spec.Actors {
		own, strange := r.ownersFor(a.Name, owners)
		c := cell{name: a.Name, owner: somebodyElse(a.Name)}
		if signedIn || (a.Role != "" && slices.Contains(roles, a.Role)) {
			c.allowed = true
			allowed = append(allowed, c)
			continue
		}
		if pl.owned {
			for _, o := range own {
				if ownerMay(a) {
					allowed = append(allowed, cell{name: a.Name, owner: o, allowed: true, owns: true})
				} else {
					// The interesting target of a weak login is the user's own object.
					refused = append(refused, cell{name: a.Name, owner: o, own: true})
				}
			}
			if len(strange) == 0 {
				return fail("there is no second owner", "without an object of somebody else, ownership cannot be tested")
			}
			r.checkGroups(pl, a)
			for _, o := range strange {
				refused = append(refused, cell{name: a.Name, owner: o, foreign: true})
			}
			continue
		}
		others := r.othersFor(pl, a.Name)
		for _, o := range others {
			refused = append(refused, cell{name: a.Name, owner: o})
		}
		for _, o := range own {
			if pl.primary != "" && !slices.Contains(others, o) {
				// The application may let the owner in although the rule does not.
				refused = append(refused, cell{name: a.Name, owner: o, own: true})
			}
		}
	}
	r.checkOutside(pl, refused)
	for _, o := range r.othersFor(pl, "") {
		refused = append(refused, cell{name: Anonymous, owner: o, foreign: pl.owned})
	}
	if pl.link != nil {
		with, alone := pl.withLink(refused, r.relationOf)
		if alone && (len(allowed) > 0 || len(rule.Grants) == 0) {
			return with, nil
		}
		pl.link.with = &with
		pl.request = pl.request.withoutCode(pl.link.keys, false)
	}
	if len(allowed) == 0 {
		return fail("nobody may use this route", "without somebody who succeeds, a refusal proves nothing")
	}
	pl.cells = append(allowed, refused...)
	if pl.owned && !rule.Reveals && r.spec.Objects[pl.primary].Missing == nil {
		return fail("the object has no Missing", "a foreign object cannot be compared with one that does not exist")
	}
	return pl, nil
}

// somebodyElse prefers an owner who has nothing to do with the actor. It is for somebody who may use the
// object of anybody. For a refusal, one owner is not enough: see othersFor.
func (r *runner) somebodyElse(pl plan, actor string) string {
	for _, most := range []relation{stranger, mate} {
		for _, o := range pl.owners {
			if r.relationOf(actor, o) <= most {
				return o
			}
		}
	}
	if len(pl.owners) > 0 {
		return pl.owners[0]
	}
	return ""
}

// outcome is what one attack produced.
type outcome struct {
	exchange
	problem *problem
	path    string // as requested, not escaped
	params  Params
	query   string
	marker  string       // sent in the body
	same    bool         // not sent: the own and the foreign values are equal
	untried bool         // not sent: it may reach a route that is left out or has no rule, or there is no wrong code
	other   *otherObject // whose code was sent

	sawMarker   bool     // the response holds the marker of the object
	onlyInValue bool     // it holds the marker, but only inside a value that New returned
	named       []string // the values of the object that are in the request, by their name in New
	unnamed     bool     // there is none
	sawText     bool     // the response holds Request.Shows
	changed     bool     // the object is different or gone when read back
	loggedOut   bool     // the request ended the session
	seen        *watch   // what Read showed before and after
}

// proof reports whether the response or the object shows that the request
// worked. A response to a write that still holds the old marker does not.
func (o outcome) proof(writes bool) bool {
	return o.sawMarker && !writes || o.sawText || o.changed
}

func newFailed(kind string, err error) *problem {
	return &problem{title: "no fresh " + kind + " could be created", global: true,
		reason: explain("Objects[\""+kind+"\"].New returned an error", err)}
}

// request creates fresh objects, signs in and sends one request. With missing,
// the placeholders of the primary object point nowhere. With w, the primary
// object is looked at before and after.
func (r *runner) request(pl plan, c cell, missing Params, w *watch) (out outcome) {
	stop := func(p problem) outcome { out.problem = &p; return out }
	kind := r.kind
	objectMarker := newMarker()
	var created map[string]Params
	var prob *problem
	if c.mix != nil && c.mix.swap != nil {
		created, out.same, prob = r.swapped(pl, c, objectMarker)
	} else {
		created, prob = r.create(pl, c.name, c.owner, objectMarker)
	}
	if prob != nil {
		return stop(*prob)
	}
	if out.same {
		return out
	}
	original := created[pl.primary]
	named := pl.named(created[pl.primaryKind()])
	if pl.coded {
		named = pl.link.notCode(named)
	}
	out.named, out.unnamed = named, len(named) == 0
	if missing != nil {
		if prob := r.uselessMissing(pl, named, missing, original); prob != nil {
			return stop(*prob)
		}
		merged := maps.Clone(original)
		if merged == nil {
			merged = Params{}
		}
		maps.Copy(merged, missing)
		created[pl.primary] = merged
	}
	params, name := pl.resolve(created)
	if name == Tail && pl.pattern.path == "/" {
		return stop(problem{title: "no path below the prefix is given",
			reason: "\"" + pl.pattern.String() + "\" also serves every address that no other route serves; set Params: attack.Params{attack.Tail: \"\"} to attack the start page, " +
				"or register \"" + pl.pattern.String() + "{$}\" if only the start page is meant"})
	}
	if name == Tail {
		return stop(problem{title: "no path below the prefix is given",
			reason: "the pattern matches everything below it; set attack.Tail in the Params, or register \"/{$}\" at the end to match only the prefix"})
	}
	if name != "" {
		reason := "return it from the New of the object, bind it with Param, or set Request.Params"
		if slices.Contains(pl.request.Body.keys(), name) {
			reason += "; if the body needs the braces themselves, set Params: {\"" + name + "\": \"{" + name + "}\"}"
		}
		if len(pl.rule.Objects) == 0 && slices.Contains(pl.pattern.placeholders(), name) {
			reason = "the rule names no object; if {" + name + "} is one, such as an account, add .On(\"account\") to the rule and an entry in Objects whose New returns it, or else set Request.Params"
		}
		return stop(problem{title: "nothing fills {" + name + "}", reason: reason})
	}
	if c.mix != nil && c.mix.swap == nil {
		if params, prob = r.mixed(pl, c, params); prob != nil {
			return stop(*prob)
		}
		if out.same = params == nil; out.same {
			return out
		}
	}
	if c.code != "" {
		if params, pl.request, prob = r.spoil(pl, c, params, original, &out); prob != nil {
			return stop(*prob)
		}
		if out.untried {
			return out
		}
	}
	if pl.request.Body, prob = pl.request.Body.fill(params); prob != nil {
		return stop(*prob)
	}
	out.params = params
	out.path = decode(pl.pattern.fill(params))
	at := pl.pattern
	if c.named != nil {
		at = at.withMethod(c.named.method)
		if out.untried = r.mayReachOther(at, params); out.untried {
			return out
		}
	}

	// In an application with one session per user, the login of the actor must
	// come last if the actor is also the reader.
	readerFirst := false
	if w != nil {
		name := r.readerOf(pl.primary, r.partner(c.name, c.owner, pl.primary))
		if w.reader, prob = r.signIn(name, true); prob != nil {
			return stop(*prob)
		}
		if readerFirst = r.userOf(name) == r.userOf(c.name); readerFirst {
			if prob = r.look(w, pl.primary, original, objectMarker); prob != nil {
				return stop(*prob)
			}
		}
	}
	s, prob := r.signIn(c.name, false)
	if prob != nil {
		return stop(*prob)
	}
	if c.invented != nil {
		s.auth = c.invented.auth
	}
	if c.overdue != nil {
		s.auth, s.cookies = c.overdue.auth, c.overdue.cookies
	}
	if w != nil && !readerFirst {
		if prob = r.look(w, pl.primary, original, objectMarker); prob != nil {
			return stop(*prob)
		}
	}
	if w != nil {
		w.actor = s
	}
	out.marker = newMarker()
	prepare := r.withToken
	if c.forged != nil {
		prepare = r.forge
	}
	ready, request, prob := prepare(pl, c, s) // also in an idle round, to keep them alike
	if prob != nil {
		return stop(*prob)
	}
	if w != nil && w.idle {
		out.exchange, prob = r.idle(s)
	} else {
		ready.large, ready.host = c.large, c.host
		if c.named != nil {
			r.asked = pl.pattern.String()
			ready, request = c.named.in(ready, request, pl.pattern.method)
		}
		out.query = request.query(params, out.marker)
		if missing == nil {
			r.kind = c.kind()
		}
		out.exchange, prob = r.send(ready, at, params, request, out.marker)
		r.kind, r.asked = kind, ""
	}
	if prob != nil {
		return stop(*prob)
	}
	out.sawText = pl.request.Shows != "" && out.contains(pl.request.Shows)
	if pl.primary != "" && missing == nil {
		values := original
		if c.code != "" { // an error page may repeat the wrong one, which can hold the marker too
			values = clonedParams(original)
			for k, v := range params {
				values["sent "+k] = v
			}
		}
		out.sawMarker = out.shows(objectMarker, values)
		out.onlyInValue = !out.sawMarker && out.contains(objectMarker)
	}
	if c.allowed && s.actor != nil && r.redirectsToLogin(out) {
		res, prob := r.idle(s)
		out.loggedOut = prob == nil && res.status < 500 && !res.contains(s.actor.Sees)
	}
	if w != nil && (!c.allowed || out.status < 400) {
		if prob = r.lookAgain(w, pl.primary, original, objectMarker); prob != nil {
			return stop(*prob)
		}
	}
	return out
}

// named lists the values of the object of the rule that the request uses, by their name in
// New.
func (pl plan) named(object Params) []string {
	var out []string
	for _, k := range pl.keys() {
		from := k
		if ref, bound := pl.rule.Params[k]; bound {
			if from = ref.Key; ref.Object != pl.primaryKind() {
				continue
			}
		}
		if _, ok := object[from]; ok {
			out = append(out, from)
		}
	}
	return out
}

// uselessMissing makes sure that the request for a missing object is another one than that
// for a foreign object. Keys that look misspelled are listed.
func (r *runner) uselessMissing(pl plan, named []string, missing, original Params) *problem {
	unknown := slices.DeleteFunc(sortedKeys(missing), func(k string) bool { _, ok := original[k]; return ok })
	if len(unknown) > 0 {
		note(&r.report.missingUnknown, pl.primary+": "+inBraces(unknown))
	}
	if len(named) == 0 || slices.ContainsFunc(named, func(k string) bool { return missing[k] != "" }) {
		return nil // a list names no object, so there is nothing to compare
	}
	return &problem{title: "Missing does not fit the request",
		reason: "Missing of " + pl.primary + " has " + inBraces(sortedKeys(missing)) + ", and the request uses " + inBraces(named) +
			" of it; so the request for a missing object would be the same as for a foreign one"}
}

func inBraces(keys []string) string {
	if len(keys) == 0 {
		return "no key"
	}
	return "{" + strings.Join(keys, "}, {") + "}"
}

// unusedKeys finds names that nothing asks for. They are probably misspelled, and what they
// should have filled may have come from somewhere else.
func (r *runner) unusedKeys(pl plan) []problem {
	keys := pl.keys()
	for _, page := range append([]string{pl.request.Token.From}, slices.Collect(maps.Values(pl.request.Token.FromFor))...) {
		if p, err := parsePattern(page); err == nil {
			of := plan{pattern: p, request: r.requestFor(p)}
			keys = append(keys, of.keys()...)
		}
	}
	unknown := func(k string) bool { return !slices.Contains(keys, k) }
	var out []problem
	if names := slices.DeleteFunc(sortedKeys(pl.request.Params), func(k string) bool { return !unknown(k) }); len(names) > 0 {
		out = append(out, problem{title: "Request.Params has a key that is not used",
			reason: "the pattern, Query, Body and Header have no " + inBraces(names)})
	}
	if names := slices.DeleteFunc(sortedKeys(pl.rule.Params), func(k string) bool { return !unknown(k) }); len(names) > 0 {
		out = append(out, problem{title: "Param in the rule names a placeholder that is not used",
			reason: "the pattern, Query, Body and Header have no " + inBraces(names)})
	}
	return out
}

// create makes one fresh object of every kind for one owner.
func (r *runner) create(pl plan, actor, owner, marker string) (map[string]Params, *problem) {
	created := map[string]Params{}
	for _, k := range pl.kinds {
		m := marker
		if k != pl.primary {
			m = newMarker()
		}
		params, err := r.spec.Objects[k].New(r.partner(actor, owner, k), m)
		if err != nil {
			return nil, newFailed(k, err)
		}
		created[k] = params
	}
	return created, nil
}

// keys lists what the request needs: first the placeholders of the path in
// order, then what only the query needs, then the body, then what only a header needs.
func (pl plan) keys() []string {
	out := pl.pattern.placeholders()
	for _, k := range slices.Concat(keysIn(pl.request.Query), pl.request.Body.keys(), keysIn(pl.request.Header)) {
		if !slices.Contains(out, k) {
			out = append(out, k)
		}
	}
	return out
}

// resolve finds a value for every key, or names one without.
func (pl plan) resolve(created map[string]Params) (Params, string) {
	out := Params{}
	for _, name := range pl.keys() {
		var v string
		var ok bool
		if ref, bound := pl.rule.Params[name]; bound {
			v, ok = created[ref.Object][ref.Key]
		} else {
			if pl.primaryKind() != "" {
				v, ok = created[pl.primaryKind()][name]
			}
			if !ok {
				v, ok = pl.request.Params[name]
			}
		}
		if !ok || (v == "" && name != Tail) {
			return nil, name
		}
		out[name] = v
	}
	return out, ""
}

func (pl plan) primaryKind() string {
	if len(pl.rule.Objects) == 1 {
		return pl.rule.Objects[0]
	}
	return ""
}

// read fetches the object through its Read route.
func (r *runner) read(s session, kind string, params Params) (exchange, *problem) {
	p, _ := parsePattern(r.spec.Objects[kind].Read)
	for _, name := range p.placeholders() {
		if params[name] == "" {
			return exchange{}, &problem{title: "nothing fills {" + name + "} in the Read of " + kind, global: true,
				reason: "return it from the New of the object"}
		}
	}
	req := r.asReader(p, r.requestFor(p).withoutBody(), s.actor)
	values := maps.Clone(params)
	for k, v := range req.Params {
		if values[k] == "" {
			values[k] = v
		}
	}
	return r.send(s, p, values, req, "")
}

// requestFor returns the entry of a route in Requests.
func (r *runner) requestFor(p pattern) Request {
	var out Request
	for key, req := range r.spec.Requests {
		if q, err := parsePattern(key); err == nil && q == p {
			out = req
			break
		}
	}
	if p.fallback && out.Params[Tail] == "" {
		out.Params = maps.Clone(out.Params)
		if out.Params == nil {
			out.Params = Params{}
		}
		_, host := r.spec.Target.origin(p)
		out.Params[Tail] = r.unserved(host)
	}
	return out
}

func (q Request) withoutBody() Request {
	q.Body, q.Token, q.Extra, q.MaxBody = Body{}, Token{}, nil, 0
	return q
}

func (q Request) query(values Params, marker string) string {
	v := url.Values{}
	for name, text := range q.Query {
		v.Set(name, fillText(text, values, marker))
	}
	return v.Encode()
}

// invalid checks the names of the headers. Their values are never reported.
func (q Request) invalid() *problem {
	if slices.Contains(q.RedirectIn, "") {
		return &problem{title: "RedirectIn has an empty name", reason: "it needs the name of a parameter, such as \"next\""}
	}
	seen := map[string]bool{}
	for _, name := range sortedKeys(q.Header) {
		usual := http.CanonicalHeaderKey(name)
		if seen[usual] {
			return &problem{title: "Header has " + usual + " twice", reason: "the names differ only in upper and lower case, and only one of them would be sent"}
		}
		seen[usual] = true
		switch {
		case slices.Contains([]string{"Cookie", "Authorization", "Host"}, http.CanonicalHeaderKey(name)):
			return &problem{title: "Header cannot set " + http.CanonicalHeaderKey(name), reason: "it belongs to the login of the actor; set it in Auth"}
		case name == "" || strings.ContainsFunc(name, func(c rune) bool { return c <= ' ' || c >= 127 || strings.ContainsRune(`()<>@,;:\"/[]?={}`, c) }):
			return &problem{title: "a name in Header is not valid", reason: "a header name has only letters, digits and hyphens"}
		}
	}
	return nil
}

type session struct {
	actor *Actor
	auth  Auth

	// Only for the request that needs a CSRF token.
	cookies            []*http.Cookie
	tokenHeader, token string
	forged             *forged
	formInQuery        bool // the form is sent with GET: by a browser only in the address
	large              *largeBody
	host               *foreignHost

	coded bool // the request held a secret code
}

// loginUse keeps the login of a reader apart from the one that attacks, also if
// both belong to the same actor.
type loginUse struct {
	actor  string
	reader bool
}

// signIn returns a login that was alive a moment ago. A login is used again as
// long as LoginCheck shows that it is alive, but only on the same route and only
// until something is written: a request can weaken a login without ending it, and
// later refusals would then prove nothing.
func (r *runner) signIn(name string, reader bool) (session, *problem) {
	a := r.actor(name)
	if a == nil {
		return session{}, nil // anonymous
	}
	use := loginUse{actor: name, reader: reader}
	s, ok := r.alive[use]
	if !ok && !reader && r.reuse {
		s, ok = r.last[name]
	}
	if ok {
		if res, prob := r.idle(s); prob == nil && res.status < 400 && res.contains(a.Sees) {
			r.aliveAt[name] = len(r.wrote)
			return s, nil
		}
		delete(r.alive, use)
	}
	auth, err := a.Login()
	if err != nil {
		return session{}, &problem{title: name + " could not sign in", global: true, reason: explain("Login returned an error", err) + r.sinceAlive(name)}
	}
	if auth == nil {
		return session{}, &problem{title: name + " could not sign in", global: true, reason: "Login returned neither credentials nor an error" + r.sinceAlive(name)}
	}
	s = session{actor: a, auth: auth}
	res, prob := r.idle(s)
	if prob != nil {
		return session{}, prob
	}
	if res.status >= 400 || !res.contains(a.Sees) {
		return session{}, &problem{title: "the login of " + name + " is not alive", global: true, status: res.status,
			reason: "LoginCheck does not show the text in Sees, so a refusal would prove nothing" + r.sinceAlive(name)}
	}
	r.alive[use], r.last[name], r.aliveAt[name] = s, s, len(r.wrote)
	if r.secrets.wanted {
		if c, prob := r.credentialsOf(a, auth); prob == nil {
			r.secrets.login(credentials{}, c, a.user())
		}
	}
	return s, nil
}

// sinceAlive says that a login worked before, and which routes wrote something since then: one
// of them may have ended the account. The answer stays the same for the rest of the run, so
// that one problem is one entry in the report.
func (r *runner) sinceAlive(name string) string {
	at, before := r.aliveAt[name]
	if !before {
		return ""
	}
	if r.ended[name] == "" {
		var routes []string
		for _, s := range slices.Backward(r.wrote[at:]) {
			if !slices.Contains(routes, s) {
				routes = append(routes, s)
			}
		}
		text := "; it worked before in this run, so an earlier request may have ended it or changed the account"
		if n := len(routes); n > 0 {
			text += ". Since then, the last to write was " + strings.Join(routes[:min(n, 3)], ", before it ")
		}
		r.ended[name] = text
	}
	return r.ended[name]
}

// sendsMarker reports whether the ordinary request stores the marker somewhere, as far as known.
func (q Request) sendsMarker() bool {
	return strings.Contains(q.Body.Data, Marker) || slices.ContainsFunc(slices.Collect(maps.Values(q.Query)), func(v string) bool { return strings.Contains(v, Marker) })
}

func (r *runner) send(s session, p pattern, params Params, request Request, marker string) (exchange, *problem) {
	if prob := request.invalid(); prob != nil {
		return exchange{}, prob
	}
	for _, k := range append(keysIn(request.Query), keysIn(request.Header)...) {
		if params[k] == "" {
			return exchange{}, &problem{title: "nothing fills {" + k + "}", reason: "Header or Query of " + p.String() + " needs it; return it from New, or set Request.Params"}
		}
	}
	body := request.Body
	scheme, host := r.spec.Target.origin(p)
	if prob := r.reachesFallback(p, host, p.fill(params)); prob != nil {
		return exchange{}, prob
	}
	data := body.withMarker(marker)
	query := request.query(params, marker)
	if s.formInQuery {
		query = strings.Trim(query+"&"+data, "&")
		if s.forged != nil {
			data, body.ContentType = "", ""
		}
	}
	if query != "" {
		query = "?" + query
	}
	req, err := http.NewRequest(p.method, scheme+"://"+host+p.fill(params)+query, strings.NewReader(data))
	if err != nil {
		return exchange{}, &problem{title: "the request cannot be built", reason: "the pattern or a placeholder value is not valid in a URL"}
	}
	if data == "" {
		req.Body, req.ContentLength = http.NoBody, 0
	}
	if body.ContentType != "" {
		req.Header.Set("Content-Type", body.ContentType)
	}
	if s.large != nil {
		s.large.replace(req, body, data)
	}
	if p.writes() || r.asked != "" { // like a browser on the application's own page
		req.Header.Set("Origin", scheme+"://"+host)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	if s.forged != nil {
		req.Header.Set("Origin", s.forged.originFor(scheme, host))
		if s.forged.origin == "" {
			req.Header.Del("Origin")
		}
		req.Header.Del("Sec-Fetch-Site")
		if s.forged.fetch != "" {
			req.Header.Set("Sec-Fetch-Site", s.forged.fetch)
		}
		if s.forged.cors {
			req.Header.Set("Sec-Fetch-Mode", "cors")
		}
	}
	for name, text := range request.Header {
		v := fillText(text, params, marker)
		if strings.ContainsAny(v, "\r\n\x00") {
			return exchange{}, &problem{title: "the value of the header " + name + " is not valid", reason: "it holds a line break"}
		}
		req.Header.Set(name, v)
	}
	if s.tokenHeader != "" {
		req.Header.Set(s.tokenHeader, s.token)
	}
	before := credentials{req.Header.Clone(), req.URL.Query()}
	if s.auth != nil {
		if err := s.auth(req); err != nil {
			return exchange{}, &problem{title: "the credentials of " + s.actor.Name + " could not be added", global: true,
				reason: explain("Auth returned an error", err)}
		}
	}
	r.secrets.login(before, credentials{req.Header, req.URL.Query()}, "")
	addPageCookies(req, s.cookies)
	r.secrets.sent(req, s, request)
	if s.host != nil {
		s.host.put(req, r.spec.Target.addr != "")
	}
	if p.writes() {
		clear(r.alive)
		r.wrote = append(r.wrote, p.String())
	}
	var out exchange
	ran := r.spec.Trace.during(func() {
		if s.large != nil {
			defer s.large.alone()()
		}
		out = r.spec.Target.do(req)
	})
	r.secrets.given(out)
	login, _ := parsePattern(r.spec.LoginCheck)
	r.report.meet(p, req.URL.EscapedPath(), out.guard, p.withMethod("") == login.withMethod(""))
	if !r.kind.isNew() {
		r.report.ranAny.add(p.String(), ran)
	}
	if r.kind != "" {
		if r.report.ran[r.kind] == nil {
			r.report.ran[r.kind] = ranOn{}
		}
		r.report.ran[r.kind].add(cmp.Or(r.about, r.asked, p.String()), ran)
	}
	if out.host = host; s.host != nil {
		out.host = s.host.host
	}
	if refused, _ := out.guard.Host(); refused && s.host == nil {
		return out, r.refusedHost(p, host)
	}
	if out.failed == nil && !r.kind.isNew() {
		s.coded = r.sendsCode(p, request)
		r.observe(s, p, params, out)
	}
	return out, out.failed
}

// attackRoute first lets everybody in who should get in, then attacks.
func (r *runner) attackRoute(p pattern, rule access.Rule) {
	note(&r.report.attacked, p.String())
	defer r.readLog()
	pl, prob := r.plan(p, rule)
	// This does not wait for a success, because the report speaks about every write.
	r.report.corsOther = r.report.corsOther || p.writes() && !pl.nobody && (prob != nil || !pl.request.sentUnasked(p))
	if prob != nil {
		r.undecided(p, *prob, "")
		return
	}
	if pl.link != nil {
		with := &pl
		if !pl.alone {
			with = pl.link.with
		}
		if prob := r.checkCode(*with); prob != nil {
			r.undecided(p, *prob, "")
			return
		}
		for _, prob := range r.unusedKeys(*with) {
			r.undecided(p, prob, "")
		}
		in := map[string]bool{}
		if !pl.alone {
			in = r.attackCells(pl)
		}
		r.attackLink(*with, in)
		return
	}
	for _, prob := range r.unusedKeys(pl) {
		r.undecided(p, prob, "")
	}
	if pl.nobody {
		clear(r.alive)
		r.attackNobody(pl)
		return
	}
	r.attackCells(pl)
}

// attackCells is attackRoute for a rule that somebody satisfies without a code. It returns the actors
// who got in although the rule does not let them.
func (r *runner) attackCells(pl plan) map[string]bool {
	p := pl.pattern
	if p.fallback {
		note(&r.report.fallbacks, p.String())
	}
	if _, known := r.compared[pl.primary]; pl.owned && !pl.rule.Reveals && !known {
		r.compared[pl.primary] = p
	}
	pl.strange = r.strangers(pl)
	clear(r.alive)
	gotIn := map[string]bool{}    // refused actors who got in
	atOthers := map[string]bool{} // at an object of somebody else
	succeeded, proof, effect := false, false, false
	var owners []cell // who succeeded with an own object
	var got []success
	var maybe []success // answered, but turned away or without a proof
	known := false      // an own object is recognized by its marker or a change
	var turnedAway []success
	for _, c := range pl.cells {
		if gotIn[c.name] && (c.own || !atOthers[c.name]) {
			continue // the own object is nothing special then
		}
		out := r.attempt(pl, c)
		if c.allowed {
			if out.problem == nil {
				out.problem = r.judgeAllowed(pl, c, out)
			}
			if out.problem != nil {
				if out.status > 0 {
					maybe = append(maybe, success{c, out})
				}
				r.undecided(p, *out.problem, c.name)
				continue
			}
			succeeded = true
			got = append(got, success{c, out})
			proof = proof || out.proof(p.writes())
			effect = effect || out.changed
			if c.owns {
				owners = append(owners, c)
				known = known || out.changed || out.sawMarker && !p.writes()
			}
			r.report.hold(p.String(), false)
			r.measured(pl, c, getsIn)
			continue
		}
		before := r.report.held
		visitor := c.name == Anonymous && (p.method == http.MethodGet || p.writes()) && pl.link == nil
		got := r.judgeRefused(pl, c, out, succeeded, proof)
		if got {
			gotIn[c.name], atOthers[c.name] = true, !c.own
		}
		if out.problem == nil {
			turnedAway = append(turnedAway, success{c, out})
		}
		switch {
		case got:
			r.measured(pl, c, breaksIn)
		case r.report.held > before:
			r.measured(pl, c, refused)
			if visitor {
				r.visits = append(r.visits, refusedVisit{pl, c, proof, out})
			}
		default:
			r.measured(pl, c, undecidable)
		}
		if p.writes() && !effect && r.report.held > before {
			note(&r.report.unchecked, p.String())
		}
	}
	turnedAway = slices.DeleteFunc(turnedAway, func(s success) bool { return gotIn[s.cell.name] })
	r.rememberWorked(pl, got, turnedAway, proof)
	for _, c := range owners {
		r.attackMixed(pl, c, proof, known)
	}
	// Evidence of these attacks counts whether or not every allowed actor got through.
	clear(r.alive)
	if p.writes() {
		if !succeeded {
			got = r.ownObject(pl)
		}
		if len(got) > 0 {
			r.attackCrossSite(pl, got)
			r.attackOverride(pl, got, turnedAway)
		}
		r.attackLarge(pl, got)
		r.planExtra(pl, got)
	}
	if byLink(p) {
		r.attackByLink(pl, got, maybe)
		clear(r.alive)
		r.attackList(pl, got, maybe)
	}
	if len(got) > 0 {
		clear(r.alive)
		r.attackCORS(pl, got)
		r.attackHost(pl, got)
		r.reuse = !p.writes() // a write can weaken a login
		r.attackRedirect(pl, got[0], r.openSignedIn(pl, got))
		r.reuse = false
		clear(r.alive)
	}
	if !succeeded {
		return gotIn
	}
	if pl.request.CountsViews && !byLink(p) {
		note(&r.report.countsNothing, p.String())
	}
	if byLink(p) {
		r.tryHead(pl, turnedAway)
	}
	return gotIn
}

// ownCells returns the actors whom the rule lets in regardless of the owner, each with
// an object of their own. attackRoute gave them one of somebody else.
func (r *runner) ownCells(pl plan) []cell {
	var out []cell
	for _, c := range pl.cells {
		if !c.allowed || c.owns || pl.primary == "" {
			continue
		}
		for _, a := range r.spec.Actors {
			// Everybody may use a public route, also with a login.
			if c.name != a.Name && c.name != Anonymous {
				continue
			}
			own, _ := r.ownersFor(a.Name, pl.owners)
			for _, o := range own {
				if c.owner != o {
					out = append(out, cell{name: a.Name, owner: o, allowed: true})
				}
			}
		}
	}
	return out
}

// ownObject is for a route where nobody got through with an object of somebody else. It
// returns the first actor who gets through with an own one. The finding that the others
// were turned away remains.
func (r *runner) ownObject(pl plan) []success {
	for _, c := range r.ownCells(pl) {
		if out := r.attempt(pl, c); out.problem == nil && r.judgeAllowed(pl, c, out) == nil {
			return []success{{c, out}}
		}
	}
	return nil
}

// success is an allowed actor who got through, and how.
type success struct {
	cell cell
	out  outcome
}

// judgeAllowed returns nil if the allowed actor verifiably got through.
func (r *runner) judgeAllowed(pl plan, c cell, out outcome) *problem {
	p := &problem{status: out.status}
	switch {
	case cannotJudge(out.status):
		p.title, p.reason = "the application failed for an allowed actor", "a server error, a timeout or a rate limit says nothing about access"
	case out.status >= 400:
		p.title, p.reason = "an allowed actor was turned away",
			"the rule lets this actor in; either the rule is wrong, or the request needs a body or parameters in Requests"
	case pl.request.Shows != "" && !out.sawText:
		p.title, p.reason = "the response to an allowed actor lacks the text in Shows", "the request may have failed, or Shows is wrong"
	case c.owns && out.unnamed && !out.changed && (!out.sawMarker || pl.pattern.writes()):
		// A list may show the object without being asked for it.
		p.title, p.reason = "the request names no "+pl.primaryKind(), "the rule is about its owner, but no placeholder, Query, Body or Header has a value that New returned, "+
			"and the answer does not show the object; so nothing tells which one is meant"
	case out.proof(pl.pattern.writes()) || out.loggedOut || c.name == Anonymous && !pl.coded:
		return nil
	case r.redirectsToLogin(out) || r.isRefusal(out, c.name):
		p.title, p.reason = "an allowed actor got the answer of a refusal", "set Request.Shows to a text that only a successful response has"
	case pl.primary == "":
		return nil
	case !pl.pattern.writes():
		p.title, p.reason = "the response to an allowed actor does not show the marker", "set Request.Shows to a text that only a successful response has"
		if out.onlyInValue {
			p.reason = onlyInValue + "; " + p.reason
		}
	case r.spec.Objects[pl.primary].Read != "":
		p.title, p.reason = "the change by an allowed actor cannot be read back",
			"send attack.Marker in the body, or set Request.Shows to a text that only a successful response has"
		if pl.request.sendsMarker() {
			p.reason = "the request sends attack.Marker, but Read of " + pl.primary + " (" + r.spec.Objects[pl.primary].Read + ") does not show it; " +
				"if this route writes something else, name an object of its own in the rule, with its own Read, or set Request.Shows to a text that only a successful response has"
		}
	default:
		p.title, p.reason = "nothing proves that the write by an allowed actor worked", "set Read for the object, or Request.Shows"
	}
	return p
}

// judgeRefused returns whether the actor provably got in.
func (r *runner) judgeRefused(pl plan, c cell, out outcome, succeeded, proof bool) bool {
	p := pl.pattern
	if out.problem != nil {
		r.undecided(p, *out.problem, c.name)
		return false
	}
	object := ""
	if pl.primary != "" {
		object = fmt.Sprintf(" on a fresh %s", pl.primary)
		if pl.owned || c.own {
			object += " of " + c.owner
			if r.relationOf(c.name, c.owner) == mate {
				object += ", who is in the same group"
			}
		}
	}
	id := roleMissing
	if c.own {
		id = ownerRole
	} else if pl.owned {
		id = foreignObject
	} else if slices.ContainsFunc(pl.rule.Grants, func(g access.Grant) bool { return g.Who == access.WhoSignedIn }) {
		id = visitorGetsIn
	}
	before := ""
	if c.name == Anonymous && id != visitorGetsIn { // whatever else the rule asks for, a login is missing first
		id, before = visitorGetsIn, id
	}
	f := proven(id, p.String())
	f.before = before
	if id == foreignObject {
		f.group = r.groupMayOwn(pl.primary, c)
	}
	f.what = out.did(p)
	f.repeat = fmt.Sprintf("%s as %s%s (credentials omitted)", p, c.name, object)
	switch {
	case out.changed:
		f.evidence = "the object was changed or gone when " + r.readerText(pl.primary) + " read it back"
	case out.sawMarker:
		f.evidence = "the response contained the unique marker of the object"
	case out.sawText:
		f.evidence, f.byShows = provenByShows, true
	default:
		r.judgeNoEvidence(pl, c, out, succeeded, proof)
		return false
	}
	r.report.add(f, c.name, "", out.status)
	return true
}

func (r *runner) judgeNoEvidence(pl plan, c cell, out outcome, succeeded, proof bool) {
	p := pl.pattern
	switch {
	case cannotJudge(out.status):
		r.undecided(p, problem{title: "the attack ended in an error", status: out.status,
			reason: "a server error, a timeout or a rate limit is not a refusal"}, c.name)
		return
	case !succeeded:
		// A finding already says that nobody succeeded. A refusal proves nothing.
		return
	}
	if slices.Contains(pl.strange, c.name) {
		r.undecided(p, problem{title: "the CSRF token of " + c.name + " may belong to a visitor", status: out.status,
			reason: "the page with the token answers this actor like a visitor without a login, but not everybody who may use the route; " +
				"so the refusal may come from the defence against CSRF; name another page in FromFor"}, c.name)
		return
	}
	compared := c.foreign && !pl.rule.Reveals
	hidden := r.hidesFromRole(pl, c, out)
	if out.status < 400 && !compared && !r.isRefusal(out, c.name) {
		r.undecided(p, problem{title: "cannot tell success from refusal", status: out.status,
			reason: "the answer is not an error, and it is neither the login page nor one of Spec.Refusals; it may hold data without the marker"}, c.name)
		return
	}
	if hidden {
		if _, known := r.compared[pl.primary]; !known {
			r.compared[pl.primary] = p
		}
	}
	if (compared || hidden) && !r.sameAsMissing(pl, c, out) {
		return
	}
	r.report.hold(p.String(), !proof && out.status >= 400)
}

// hidesFromRole reports whether the answer to an actor whom a rule without an owner refuses can be
// compared with that for a missing object. The rule must not reveal existence, and the actor must
// not see the object anyway, as one may who can read a thing but not change it. If only a Missing that
// fits the request lacks, the route is listed.
func (r *runner) hidesFromRole(pl plan, c cell, out outcome) bool {
	if pl.owned || pl.primary == "" || pl.rule.Reveals || c.own || out.unnamed || r.relationOf(c.name, c.owner).own() {
		return false
	}
	if rule, ok := r.readRule(pl.primary); ok && r.readsForeign(rule, c.name) {
		return false
	}
	missing := r.spec.Objects[pl.primary].Missing
	if slices.ContainsFunc(out.named, func(k string) bool { return missing[k] != "" }) {
		return true
	}
	line := pl.pattern.String()
	if len(missing) > 0 {
		line += ": Missing of " + pl.primary + " has " + inBraces(sortedKeys(missing)) + ", and the request uses " + inBraces(out.named)
	}
	note(&r.report.existence, line)
	return false
}

// sameAsMissing checks that a foreign object looks like a missing one. A
// difference must show up in every round, so that chance does not decide. See surely.
func (r *runner) sameAsMissing(pl plan, c cell, out outcome) bool {
	p := pl.pattern
	result, missingStatus, ok := r.compareInTurn(pl, c, out, func() outcome {
		return r.request(pl, c, r.spec.Objects[pl.primary].Missing, nil)
	})
	switch {
	case !ok:
		return false
	case result == alike:
		return true
	case result != different:
		r.undecided(p, problem{title: "a foreign object cannot be compared with a missing one", status: out.status,
			reason: "the answers to the same request are different each time; leave out what changes, such as a text that is chosen by chance, or give a list a fixed order"}, c.name)
		return false
	}
	f := proven(foreignShows, p.String())
	f.evidence = fmt.Sprintf("a missing object is answered with %d, and the answers always differ in status, body or redirect", missingStatus)
	f.repeat = fmt.Sprintf("%s as %s, first on a fresh %s of %s, then on a missing one", p, c.name, pl.primary, c.owner)
	if !pl.owned {
		f.news = "for a rule without an owner, this attack is new in " + thirdRelease + ", so a test that was green before can fail now; " +
			"if others may learn that the object exists, say so with RevealsExistence in the rule"
	}
	if c.code != "" {
		f.by = withCode
		f.repeat += ", both with a wrong code"
	}
	r.report.add(f, c.name, "", out.status)
	return false
}

// compareInTurn repeats the request in turn with one for something that does not exist. If ok is
// false, that was reported.
func (r *runner) compareInTurn(pl plan, c cell, out outcome, missed func() outcome) (result comparison, missingStatus int, ok bool) {
	p := pl.pattern
	foreign, missing := []outcome{out}, []outcome{}
	ask := func(send func() outcome) (outcome, bool) {
		res := send()
		if res.problem == nil && res.untried {
			res.problem = &problem{title: "a foreign object cannot be compared with a missing one", reason: "in a later round, no wrong code could be made; let New return longer codes"}
		}
		if res.problem != nil {
			r.undecided(p, *res.problem, c.name)
			return res, false
		}
		if cannotJudge(res.status) {
			r.undecided(p, problem{title: "a foreign object cannot be compared with a missing one", status: res.status,
				reason: "a repeated request ended in an error"}, c.name)
			return res, false
		}
		return res, true
	}
	result = unclear
	for round := 1; round <= surely; round++ {
		for i := range 2 {
			// The order alternates, so that nothing with a period of two fits.
			if (i+round)%2 == 0 {
				a, ok := ask(missed)
				if !ok {
					return result, 0, false
				}
				missing, missingStatus = append(missing, a), a.status
			} else if round > 1 { // the first answer is there already
				a, ok := ask(func() outcome { return r.request(pl, c, nil, nil) })
				if !ok {
					return result, 0, false
				}
				foreign = append(foreign, a)
			}
		}
		if round%2 != 0 {
			continue
		}
		if result = compareAnswers(foreign, missing); result == alike {
			break
		}
	}
	return result, missingStatus, true
}

// cannotJudge reports statuses that say nothing about access.
func cannotJudge(status int) bool {
	return status >= 500 || status == http.StatusRequestTimeout ||
		status == http.StatusTooEarly || status == http.StatusTooManyRequests
}

func (e exchange) contains(s string) bool {
	if s == "" {
		return false
	}
	for _, vs := range e.header {
		for _, v := range vs {
			if strings.Contains(v, s) {
				return true
			}
		}
	}
	return strings.Contains(e.body, s)
}

// shows looks for the marker of an object, but not inside the values of its own
// placeholders: an error page may repeat the address.
func (e exchange) shows(marker string, params Params) bool {
	body, header := e.body, http.Header{}
	for k, vs := range e.header {
		header[k] = slices.Clone(vs)
	}
	for _, v := range params {
		if !strings.Contains(v, marker) {
			continue
		}
		body = strings.ReplaceAll(decode(body), v, "")
		for _, vs := range header {
			for i := range vs {
				vs[i] = strings.ReplaceAll(decode(vs[i]), v, "")
			}
		}
	}
	return exchange{header: header, body: body}.contains(marker)
}

const onlyInValue = "the marker is there, but only inside a value that New returned, such as a name in the address; that proves nothing, because an error page may repeat the address"

func newMarker() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b) // never fails since Go 1.24
	return "ghx" + hex.EncodeToString(b)
}
