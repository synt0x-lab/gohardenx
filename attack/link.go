package attack

import (
	"math/rand/v2"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/synt0x-lab/gohardenx/access"
)

// Secret links: whoever knows the code of an object may use the route, signed in or not.
//
// A rule can also let others in, such as the owner. Then a request without the code is attacked
// as if the rule had no Link, and this file is only about requests with a code. If the code is
// a part of the path, there is no request without it.

// linked is what plan knows about the code.
type linked struct {
	object, code string   // the kind, and the name of the code in New
	keys         []string // those of the request that the code fills
	inPath       bool
	attackers    []cell // whom nothing else in the rule lets in
	with         *plan  // the request with the code, if somebody needs none
	sample       Params // an object from New
}

// wrongCode names one way in which a code is wrong. The report shows it.
type wrongCode string

const (
	noCode        wrongCode = "no code"
	emptyCode     wrongCode = "an empty code"
	garbledStart  wrongCode = "one character changed at the start"
	garbledMiddle wrongCode = "one character changed in the middle"
	invalidCode   wrongCode = "an invalid code (a character that no code has)"
	halfCode      wrongCode = "half of the code"
	shortCode     wrongCode = "one character short"
	firstOfCode   wrongCode = "only the first character"
	otherCode     wrongCode = "the code of another object" // a right one, for something else
)

var wrongCodes = []wrongCode{noCode, emptyCode, garbledStart, garbledMiddle, invalidCode, halfCode, shortCode, firstOfCode, otherCode}

// linkOf returns the only Link in a rule.
func linkOf(rule access.Rule) (access.Grant, bool) {
	i := slices.IndexFunc(rule.Grants, func(g access.Grant) bool { return g.Who == access.WhoLink })
	if i < 0 {
		return access.Grant{}, false
	}
	return rule.Grants[i], true
}

// codeKeys lists the keys of a request that the code fills.
func (pl plan) codeKeys(g access.Grant) []string {
	return slices.DeleteFunc(pl.keys(), func(k string) bool {
		if ref, bound := pl.rule.Params[k]; bound {
			return ref.Object != g.Object || ref.Key != g.Code
		}
		return k != g.Code
	})
}

// takeLink takes the code out of the rule, or says why it cannot be tested.
func (pl *plan) takeLink() *problem {
	g, ok := linkOf(pl.rule)
	if !ok {
		return nil
	}
	has := func(who access.Who) bool {
		return slices.ContainsFunc(pl.rule.Grants, func(g access.Grant) bool { return g.Who == who })
	}
	switch {
	case slices.ContainsFunc(pl.rule.Grants, func(g access.Grant) bool { return g.Who == access.WhoLink && g.WithRoles != nil }):
		return &problem{title: "WithRole is used without Owner", reason: "it narrows access.Owner only; put it on that branch inside AnyOf"}
	case has(access.WhoAnyone):
		return &problem{title: "Public is combined with Link", reason: "everybody gets in without the code, so it protects nothing; remove one of them"}
	case slices.ContainsFunc(pl.rule.Grants, func(o access.Grant) bool {
		return o.Who == access.WhoLink && (o.Object != g.Object || o.Code != g.Code)
	}):
		return &problem{title: "the rule has two different codes", reason: "one request can only show what one of them opens; this version cannot test it"}
	case strings.TrimSpace(g.Code) == "":
		return &problem{title: "Link names no code", reason: "it needs the name of the value from New that is the secret"}
	case len(pl.rule.Objects) != 1 || pl.rule.Objects[0] != g.Object:
		return &problem{title: "the rule is ambiguous", reason: "a rule with Link must work on exactly that kind of object; name others with Param"}
	}
	l := &linked{object: g.Object, code: g.Code, keys: pl.codeKeys(g)}
	isCode := func(k string) bool { return slices.Contains(l.keys, k) }
	l.inPath = slices.ContainsFunc(pl.pattern.placeholders(), isCode)
	inBody := slices.ContainsFunc(pl.request.Body.keys(), isCode)
	switch elsewhere := l.inPath || slices.ContainsFunc(append(keysIn(pl.request.Query), keysIn(pl.request.Header)...), isCode); {
	case !elsewhere && inBody:
		return &problem{title: "the code is only in the Body", reason: "Link is about a code in the path, in Query or in Header; this version cannot test one in the Body"}
	case !elsewhere:
		return &problem{title: "the request has no code", reason: "the rule names the code {" + g.Code + "}, and neither the path nor Query or Header in Requests has it"}
	case inBody && !l.inPath:
		return &problem{title: "the code is in the Body too", reason: "then a request without the code would still have it; send it only in Query or Header"}
	}
	pl.link = l
	pl.rule.Grants = slices.DeleteFunc(slices.Clone(pl.rule.Grants), func(g access.Grant) bool { return g.Who == access.WhoLink })
	return nil
}

// withLink returns the plan with the code, and says whether there is no other.
func (pl plan) withLink(refused []cell, relationOf func(actor, owner string) relation) (with plan, alone bool) {
	for _, c := range refused {
		// What an own object shows to its owner is no question of the code.
		if !relationOf(c.name, c.owner).own() {
			pl.link.attackers = append(pl.link.attackers, cell{name: c.name, owner: c.owner})
		}
	}
	with = pl
	with.coded, with.owned = true, false
	with.alone = pl.link.inPath || len(pl.rule.Grants) == 0
	with.cells = []cell{{name: Anonymous, owner: pl.owners[0], allowed: true}}
	return with, with.alone
}

// withoutCode returns the request without these keys. What holds nothing else is left out.
func (q Request) withoutCode(keys []string, keepNames bool) Request {
	cut := func(texts map[string]string) map[string]string {
		out := map[string]string{}
		for name, text := range texts {
			rest := text
			for _, k := range keys {
				rest = strings.ReplaceAll(rest, "{"+k+"}", "")
			}
			if rest == text || keepNames || len(keysIn(map[string]string{name: rest})) > 0 {
				out[name] = rest
			}
		}
		return out
	}
	q.Query, q.Header = cut(q.Query), cut(q.Header)
	return q
}

// sendsCode reports whether a request to a route with Link holds the code.
func (r *runner) sendsCode(p pattern, q Request) bool {
	rule, ok := r.links[p]
	if !ok {
		return false
	}
	g, _ := linkOf(rule)
	return len((plan{pattern: p, rule: rule, request: q.withoutBody()}).codeKeys(g)) > 0
}

// findLinks remembers the routes with Link, and every code that New returns: a wrong code must
// not be the right one of something else.
func (r *runner) findLinks() {
	r.links, r.codes, r.once = map[pattern]access.Rule{}, map[string][]string{}, map[string]bool{}
	names := map[string][]string{} // of the codes, by kind
	for _, key := range sortedKeys(r.spec.Rules) {
		p, err := parsePattern(key)
		if g, ok := linkOf(r.spec.Rules[key]); ok && err == nil {
			r.links[p] = r.spec.Rules[key]
			note2(names, g.Object, g.Code)
		}
	}
	for kind, codes := range names {
		o := r.spec.Objects[kind]
		create := o.New
		if create == nil {
			continue
		}
		o.New = func(owner, marker string) (Params, error) {
			params, err := create(owner, marker)
			for _, name := range codes {
				if v := params[name]; v != "" {
					note2(r.codes, kind, v)
				}
			}
			return params, err
		}
		r.spec.Objects[kind] = o // checkOnly has a copy
	}
}

func note2(lists map[string][]string, key, value string) {
	list := lists[key]
	note(&list, value)
	lists[key] = list
}

// asReader leaves the code out of a request to Read if the reader needs none. A code may work
// only once.
func (r *runner) asReader(p pattern, q Request, a *Actor) Request {
	rule, ok := r.links[p]
	if !ok || a == nil || !r.sendsCode(p, q) {
		return q
	}
	owner := slices.ContainsFunc(rule.Grants, func(g access.Grant) bool {
		return g.Who == access.WhoOwner && (g.WithRoles == nil || a.Role != "" && slices.Contains(g.WithRoles, a.Role))
	})
	g, _ := linkOf(rule)
	of := plan{pattern: p, rule: rule, request: q}
	if keys := of.codeKeys(g); (owner || r.readsForeign(rule, a.Name)) && !slices.ContainsFunc(p.placeholders(), func(k string) bool { return slices.Contains(keys, k) }) {
		return q.withoutCode(keys, false)
	}
	return q
}

// opensOnce reports whether Read shows an object only the first time, because its code is then used
// up. Then a second look would seem to say that an attack removed the object.
func (r *runner) opensOnce(kind string) bool {
	if once, known := r.once[kind]; known {
		return once
	}
	r.once[kind] = false
	p, err := parsePattern(r.spec.Objects[kind].Read)
	owners := r.ownersOf(kind)
	if err != nil || len(owners) == 0 || !r.sendsCode(p, r.requestFor(p)) {
		return false
	}
	marker := newMarker()
	params, err := r.spec.Objects[kind].New(owners[0], marker)
	if err != nil {
		return false // reported by the attacks
	}
	s, prob := r.signIn(r.readerOf(kind, owners[0]), true)
	if prob != nil {
		return false
	}
	shows := func() (yes, sure bool) {
		res, prob := r.read(s, kind, params)
		return prob == nil && res.shows(marker, params), prob == nil && !cannotJudge(res.status)
	}
	if first, _ := shows(); first {
		again, sure := shows()
		r.once[kind] = sure && !again
	}
	return r.once[kind]
}

// checkCode makes sure that New returns the code. Otherwise a fixed value in Request.Params could
// take its place.
func (r *runner) checkCode(pl plan) *problem {
	l := pl.link
	for _, k := range l.keys {
		if _, ok := pl.request.Params[k]; ok {
			return &problem{title: "Request.Params has the code", reason: "the code must be the one that New returns; remove {" + k + "} there"}
		}
	}
	created, prob := r.create(pl, "", r.somebodyElse(pl, ""), newMarker())
	if prob != nil {
		return prob
	}
	if l.sample = created[l.object]; l.sample[l.code] == "" {
		return &problem{title: "New of " + l.object + " returns no code", reason: "the rule says that the code is the value called " + l.code + ", and New does not return it, or it is empty"}
	}
	return nil
}

// byCodeAlone reports whether the request says which object it means only with the code.
func (pl plan) byCodeAlone() bool {
	return len(pl.link.notCode(pl.named(pl.link.sample))) == 0
}

func (l *linked) notCode(names []string) []string {
	return slices.DeleteFunc(slices.Clone(names), func(k string) bool { return k == l.code })
}

// Wrong codes that stay in the alphabet of nearly every kind of code: hexadecimal, base32, base58
// and base64. Upper and lower case stay as they are, because a code may ignore them.
const (
	otherDigits = "234567"
	otherLower  = "abcdef"
)

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isLower(c byte) bool { return c >= 'a' && c <= 'z' }
func isUpper(c byte) bool { return c >= 'A' && c <= 'Z' }

func allDigits(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}

// sameCode reports whether an application may take two codes for the same.
func sameCode(a, b string) bool {
	if allDigits(a) && allDigits(b) {
		return strings.TrimLeft(a, "0") == strings.TrimLeft(b, "0")
	}
	return strings.EqualFold(a, b)
}

// changeable returns the places in a code where another character makes another code. The last
// character of base64 and base32 can have bits that mean nothing, also before a dot or "=".
func changeable(code string, from int) []int {
	var out []int
	for i := from; i < len(code); i++ {
		if !isDigit(code[i]) && !isLower(code[i]) && !isUpper(code[i]) {
			continue
		}
		last := i+1 == len(code) || !isDigit(code[i+1]) && !isLower(code[i+1]) && !isUpper(code[i+1]) && !strings.ContainsRune("-_+/", rune(code[i+1]))
		if !last || allDigits(code) {
			out = append(out, i)
		}
	}
	return out
}

// fixedPart is the length of what all codes begin with, if it looks like a name or a version, such
// as "inv_" or "v1.", or like the header of a JWT. Applications often cut that off without a look.
// Something else that all codes share, such as the day on which they end, is a part of the code: it
// must not depend on the time of the run whether somebody can change it.
func fixedPart(codes []string) int {
	if len(codes) < 2 {
		return 0
	}
	first := codes[0]
	n := len(first)
	for _, c := range codes[1:] {
		i := 0
		for i < n && i < len(c) && c[i] == first[i] {
			i++
		}
		n = i
	}
	end := 0
	for i := 0; i < n; i++ {
		if !strings.ContainsRune("-_.:", rune(first[i])) {
			continue
		}
		if part := first[end:i]; !looksLikeName(part) && (end > 0 || !strings.HasPrefix(part, "eyJ")) {
			break
		}
		end = i + 1
	}
	return end
}

// looksLikeName accepts a short word in one case, with at most two digits after it, and nothing at
// all, as in "--".
func looksLikeName(s string) bool {
	word := strings.TrimRight(s, "0123456789")
	oneCase := strings.Trim(word, "abcdefghijklmnopqrstuvwxyz") == "" || strings.Trim(word, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") == ""
	return s == "" || word != "" && len(word) <= 12 && len(s)-len(word) <= 2 && oneCase
}

// candidates returns codes that are wrong in this way, or none if this code cannot be.
func (w wrongCode) candidates(code string, codes []string) []string {
	replace := func(at int, by byte) string { return code[:at] + string(by) + code[at+1:] }
	places := changeable(code, fixedPart(codes))
	body := strings.TrimRight(code, "=")
	switch w {
	case garbledStart, garbledMiddle:
		if w == garbledMiddle && len(places) > 0 {
			middle := slices.IndexFunc(places, func(i int) bool { return i >= len(code)/2 })
			if middle < 0 {
				middle = len(places) - 1
			}
			places = places[max(middle, 1):] // the first one is the start
		}
		if len(places) == 0 {
			return nil
		}
		at, others := places[0], otherLower
		switch {
		case isDigit(code[at]):
			others = otherDigits
		case isUpper(code[at]):
			others = strings.ToUpper(otherLower)
		}
		var out []string
		for _, i := range rand.Perm(len(others)) {
			if others[i] != code[at] {
				out = append(out, replace(at, others[i]))
			}
		}
		return out
	case invalidCode:
		at := min(fixedPart(codes), len(code)-1)
		if len(places) > 0 {
			at = places[len(places)/2]
		}
		for _, c := range []byte("!*~") {
			if strings.IndexByte(code, c) < 0 {
				return []string{replace(at, c)}
			}
		}
	case halfCode:
		return cutTo(body, len(body)/2)
	case shortCode:
		return cutTo(body, len(body)-1)
	case firstOfCode:
		return cutTo(body, 1)
	}
	return nil
}

// scramble returns a code of the same form that belongs to nothing.
func scramble(code string, from int) string {
	b := []byte(code)
	for i := from; i < len(b); i++ {
		switch c := b[i]; {
		case isDigit(c):
			b[i] = otherDigits[rand.IntN(len(otherDigits))]
		case isLower(c):
			b[i] = otherLower[rand.IntN(len(otherLower))]
		case isUpper(c):
			b[i] = otherLower[rand.IntN(len(otherLower))] + 'A' - 'a'
		}
	}
	return string(b)
}

func cutTo(code string, n int) []string {
	if n < 1 || n >= len(code) {
		return nil
	}
	return []string{code[:n]}
}

// spoil puts a wrong code into the request. If there is none, out.untried is set.
func (r *runner) spoil(pl plan, c cell, params, original Params, out *outcome) (Params, Request, *problem) {
	l, right := pl.link, original[pl.link.code]
	params = clonedParams(params)
	wrong := ""
	switch c.code {
	case noCode:
		return withoutKeys(params, l.keys), pl.request.withoutCode(l.keys, false), nil
	case emptyCode:
		return withoutKeys(params, l.keys), pl.request.withoutCode(l.keys, true), nil
	case otherCode:
		// All objects of a user may have one code, as for a calendar. Then that of another user is the
		// one to try.
		owners := []string{c.owner, c.owner, c.owner}
		for _, o := range pl.owners {
			if o != c.owner {
				owners = append(owners, o)
			}
		}
		for _, owner := range owners {
			o := &otherObject{marker: newMarker()}
			var err error
			if o.params, err = r.spec.Objects[l.object].New(owner, o.marker); err != nil {
				return params, pl.request, newFailed(l.object, err)
			}
			if v := o.params[l.code]; v != "" && !sameCode(v, right) {
				wrong, out.other = v, o
				if owner != c.owner {
					note(&r.report.linkShared, pl.pattern.String())
				}
				break
			}
		}
		if wrong == "" {
			return params, pl.request, &problem{title: "two objects have the same code",
				reason: "New of " + l.object + " returned the same code for every object, also for those of different users, so the code of one opens the other; is it really the code of the object?"}
		}
	default:
		if c.scrambled {
			right = scramble(right, fixedPart(r.codes[l.object]))
		}
		// The codes of New hold the right one too.
		for _, v := range c.code.candidates(right, r.codes[l.object]) {
			if !slices.ContainsFunc(r.codes[l.object], func(live string) bool { return sameCode(live, v) }) {
				wrong = v
				break
			}
		}
		if wrong == "" {
			out.untried = true
			return params, pl.request, nil
		}
	}
	for _, k := range l.keys {
		params[k] = wrong
	}
	return params, pl.request, nil
}

func withoutKeys(params Params, keys []string) Params {
	for _, k := range keys {
		delete(params, k)
	}
	return params
}

func clonedParams(p Params) Params {
	out := Params{}
	for k, v := range p {
		out[k] = v
	}
	return out
}

// otherObject is the one whose code was sent.
type otherObject struct {
	params Params
	marker string
}

// tries collects what the same kind of result has in common, for one entry in the report.
type tries struct {
	codes    []wrongCode
	actors   []string
	statuses []int
	how      string
	did      []string  // the worst of it
	by       wrongCode // the first code that did that, and how it showed
}

// opened is add for a code that opened the route. If another code did something worse than the first one,
// the report tells of that.
func (t *tries) opened(c cell, p pattern, out outcome, how string) {
	did := out.did(p)
	if t.how == "" || len(did) > 0 && slices.ContainsFunc(t.did, func(old string) bool { return slices.Contains(lesser[did[0]], old) }) {
		t.how, t.did, t.by = how, did, c.code
	}
	t.add(c, out.status, how)
}

func (t *tries) add(c cell, status int, how string) {
	if !slices.Contains(t.codes, c.code) {
		t.codes = append(t.codes, c.code)
	}
	note(&t.actors, c.name)
	t.statuses = append(t.statuses, status)
	if t.how == "" {
		t.how = how
	}
}

func (t *tries) names() string {
	var out []string
	for _, w := range wrongCodes {
		if slices.Contains(t.codes, w) {
			out = append(out, string(w))
		}
	}
	return strings.Join(out, ", ")
}

func (t *tries) report(r *runner, f finding) {
	for i, status := range t.statuses {
		r.report.add(f, t.actors[min(i, len(t.actors)-1)], "", status)
	}
}

// codeResult is what became of a request with a wrong code.
type codeResult int

const (
	codeRefused codeResult = iota
	codeOpened
	codeUnclear
	codeFailed
	codeTold    // reported: the answer tells an object from a missing one, or perhaps does
	codeSaid    // reported
	codeSkipped // listed
)

// linkRun is one route that is attacked with codes.
type linkRun struct {
	r       *runner
	pl      plan
	control success
	opened  bool // the right code did

	// comparison is the wrong code that is always sent for a missing object too. Others are if they
	// bring a status that was not compared for this actor yet.
	comparison wrongCode
	compared   []int

	found, foreign, unclear, failed tries
}

// attackLink opens the route with the right code, as a visitor, and then tries wrong ones. in are
// those who got in without any code: that is a finding already.
func (r *runner) attackLink(pl plan, in map[string]bool) {
	p, route := pl.pattern, pl.pattern.String()
	clear(r.alive)
	if pl.link.inPath {
		note(&r.report.linkInPath, route)
	}
	c := pl.cells[0]
	out := r.attempt(pl, c)
	prob := out.problem
	if prob == nil {
		if prob = r.judgeAllowed(pl, c, out); prob != nil {
			prob.reason += "; this was a visitor with the right code"
		}
	}
	l := &linkRun{r: r, pl: pl, control: success{c, out}, opened: prob == nil}
	if prob != nil {
		r.undecided(p, *prob, c.name)
	} else {
		r.report.hold(route, false)
		r.measured(pl, c, getsIn)
	}
	for _, c := range pl.link.attackers {
		if !in[c.name] {
			l.attack(c)
		}
	}
	l.report()
	if n := fixedPart(r.codes[pl.link.object]); n == 1 {
		note(&r.report.linkFixed, route+": the first character")
	} else if n > 1 {
		note(&r.report.linkFixed, route+": the first "+strconv.Itoa(n)+" characters")
	}
	clear(r.alive)
	if !l.opened {
		return
	}
	got := []success{l.control}
	note(&r.report.linkCrossSite, route)
	if p.method == http.MethodGet {
		r.storedWithCode(pl, l.control)
		r.readAsOrigin(pl, got)
		r.attackHost(pl, got)
	}
	if !pl.alone {
		return // the actors who need no code were used for the rest
	}
	if p.writes() {
		r.attackLarge(pl, got)
		r.planExtra(pl, got)
	}
	r.reuse = !p.writes()
	r.attackRedirect(pl, l.control, nil)
	r.reuse = false
	clear(r.alive)
}

// skip lists a wrong code that was not tried.
func (l *linkRun) skip(w wrongCode, why string) {
	note(&l.r.report.linkUntried, l.pl.pattern.String()+": "+string(w)+", because "+why)
}

// unsuited says why a wrong code cannot be tried here, and whether that needs a line.
func (l *linkRun) unsuited(w wrongCode) (why string, skip bool) {
	pl := l.pl
	switch w {
	case noCode:
		// If somebody needs no code, attackRoute tried this. A path always has one, and a line says so.
		return "", pl.link.inPath || !pl.alone
	case emptyCode:
		if !pl.link.inPath {
			return "", false
		}
		params := clonedParams(pl.link.sample)
		for k, v := range pl.request.Params {
			params[k] = v
		}
		for name, ref := range pl.rule.Params {
			params[name] = "1"
			if ref.Object == pl.link.object {
				params[name] = pl.link.sample[ref.Key]
			}
		}
		at := pl.pattern.fill(withoutKeys(params, pl.link.keys))
		_, host := l.r.spec.Target.origin(pl.pattern)
		served := slices.ContainsFunc(l.r.spec.Routes, func(s string) bool {
			p, err := parsePattern(s)
			return err == nil && p.serves(host, at)
		})
		return "that is the address of another route", served || strings.Contains(at, "//")
	case otherCode:
		return "the request names the " + pl.link.object + " only by its code", pl.byCodeAlone()
	}
	return "", false
}

// attack tries every wrong code as one actor.
func (l *linkRun) attack(c cell) {
	broke, doubt, told := false, false, false
	unclear := false
	l.comparison, l.compared = garbledStart, nil
	for _, w := range wrongCodes {
		if why, skip := l.unsuited(w); skip {
			if why != "" {
				l.skip(w, why)
			}
			continue
		}
		if w == otherCode && broke {
			break // then the code of another object is no news
		}
		if w == otherCode && (doubt || unclear) {
			l.skip(w, "it is not clear what the other wrong codes did")
			break
		}
		c.code = w
		out := l.r.attempt(l.pl, c)
		if out.untried {
			why := "the code is too short, or what is left is the code of another object"
			l.skip(w, why)
			if w == l.comparison {
				l.comparison = invalidCode // that one is always there
			}
			continue
		}
		result, how := l.judge(c, out)
		if result == codeSkipped {
			continue
		}
		switch result {
		case codeRefused:
			if l.opened {
				l.r.report.hold(l.pl.pattern.String(), false)
				if l.pl.pattern.writes() && !l.control.out.changed {
					note(&l.r.report.unchecked, l.pl.pattern.String())
				}
			}
		case codeOpened:
			broke = true
			if w == otherCode {
				l.foreign.opened(c, l.pl.pattern, out, how)
			} else {
				l.found.opened(c, l.pl.pattern, out, how)
			}
		case codeUnclear:
			if l.opened { // otherwise a finding says already that nobody got in
				unclear = true
				l.unclear.add(c, out.status, "")
			}
		case codeFailed:
			doubt = true
			l.failed.add(c, out.status, "")
		case codeSaid:
			doubt = true
		case codeTold:
			told = true
		}
		if w == noCode && result == codeOpened {
			break // whoever needs no code gets in with a wrong one too
		}
	}
	switch {
	case broke:
		l.r.measured(l.pl, c, breaksIn)
	case !doubt && !told && !unclear && l.opened:
		l.r.measured(l.pl, c, refused)
	default:
		l.r.measured(l.pl, c, undecidable)
	}
}

// judge says what a request with a wrong code did, and how that shows.
func (l *linkRun) judge(c cell, out outcome) (codeResult, string) {
	r, pl, p := l.r, l.pl, l.pl.pattern
	if out.problem != nil {
		r.undecided(p, *out.problem, c.name)
		return codeSaid, ""
	}
	switch {
	case l.countsTries(out):
		r.undecided(p, problem{title: "a wrong code changes numbers or times of the object", status: out.status,
			reason: "the right code does something else, so this may be a counter of wrong codes; let Read be a page that does not show it"}, c.name)
		return codeSaid, ""
	case out.changed:
		return codeOpened, "the object was changed or gone when " + r.readerText(pl.primary) + " read it back"
	case out.sawMarker:
		return codeOpened, "the response contained the unique marker of the object"
	case out.sawText:
		return l.judgeText(c, out)
	case cannotJudge(out.status):
		return codeFailed, ""
	case out.status >= 400:
		return l.compare(c, out), ""
	case r.isRefusal(out, c.name):
		return l.compare(c, out), ""
	}
	// The answer is no error. The right code brought the text in Shows, or changed the object, and
	// this one did not.
	if l.control.out.sawText || p.writes() && l.control.out.changed {
		return l.compare(c, out), ""
	}
	if out.other != nil && out.shows(out.other.marker, out.other.params) {
		return codeRefused, "" // the page is about the object whose code it is
	}
	if c.code == emptyCode && pl.link.inPath {
		l.skip(c.code, "that address is answered without an error, perhaps by something else")
		return codeSkipped, ""
	}
	if out.unnamed && l.opened {
		// Nothing but the code names the object. So without one, or with one that nobody has, the
		// answer cannot be about it.
		if c.code == noCode || c.code == emptyCode {
			return codeRefused, ""
		}
		nobodys := c
		nobodys.scrambled = true
		return l.alike(c, out, func() outcome { return r.request(pl, nobodys, nil, nil) }), ""
	}
	if !l.opened || !r.hidesFromRole(pl, c, out) {
		return codeUnclear, ""
	}
	if l.told(c) {
		return codeTold, ""
	}
	if l.compares(c, out) {
		return l.compare(c, out), ""
	}
	return l.alike(c, out, func() outcome { return r.request(pl, c, r.spec.Objects[pl.primary].Missing, nil) }), ""
}

// alike compares an answer with that for something that does not exist. If they are the same, it is
// a refusal, whatever its status says.
func (l *linkRun) alike(c cell, out outcome, missing func() outcome) codeResult {
	switch result, _, ok := l.r.compareInTurn(l.pl, c, out, missing); {
	case !ok:
		return codeSaid
	case result == alike:
		return codeRefused
	}
	return codeUnclear
}

// countsTries reports whether a wrong code only changed numbers, and the right one did more.
func (l *linkRun) countsTries(out outcome) bool {
	onlyNumbers := func(o outcome) bool {
		return o.changed && o.seen != nil && !o.seen.changedForSure(o) && o.seen.numbersOnly()
	}
	return onlyNumbers(out) && !out.sawMarker && !out.sawText && !onlyNumbers(l.control.out)
}

// told reports whether a finding says already that this actor can tell an object from a missing one.
func (l *linkRun) told(c cell) bool {
	return slices.ContainsFunc(l.r.report.findings, func(f *finding) bool {
		return f.id == foreignShows && f.route == l.pl.pattern.String() && slices.Contains(f.actors, c.name)
	})
}

// compares reports whether this answer is compared with that for a missing object. Doing so with
// every one would take many requests, and an application may limit them.
func (l *linkRun) compares(c cell, out outcome) bool {
	return l.opened && (c.code == l.comparison || !slices.Contains(l.compared, out.status))
}

// compare is for an answer that is a refusal. It may still tell that the object exists.
func (l *linkRun) compare(c cell, out outcome) codeResult {
	r, pl := l.r, l.pl
	if !l.compares(c, out) {
		return codeRefused
	}
	l.compared = append(l.compared, out.status)
	if l.told(c) {
		return codeTold
	}
	if !r.hidesFromRole(pl, c, out) {
		return codeRefused
	}
	if _, known := r.compared[pl.primary]; !known {
		r.compared[pl.primary] = pl.pattern
	}
	if !r.sameAsMissing(pl, c, out) {
		return codeTold
	}
	return codeRefused
}

// judgeText is for an answer with the text in Shows, and nothing that tells whose object it is
// about.
func (l *linkRun) judgeText(c cell, out outcome) (codeResult, string) {
	r, pl := l.r, l.pl
	switch {
	case c.code == otherCode:
		// The application may look only at the code. Then this was about the other object.
		if out.shows(out.other.marker, out.other.params) || pl.pattern.writes() && l.control.out.changed {
			return codeRefused, ""
		}
		missing := r.spec.Objects[pl.primary].Missing
		if !slices.ContainsFunc(out.named, func(k string) bool { return missing[k] != "" }) {
			r.undecided(pl.pattern, problem{title: "cannot tell which object the code of another one opened", status: out.status,
				reason: "the answer has the text in Shows, and the application may only look at the code; let the page show the marker, or set Missing of " + pl.primary}, c.name)
			return codeSaid, ""
		}
		again := r.request(pl, c, missing, nil)
		switch {
		case again.problem != nil:
			r.undecided(pl.pattern, *again.problem, c.name)
			return codeSaid, ""
		case again.sawText:
			return codeRefused, ""
		}
	case out.unnamed:
		// A short code may be the right one of something that was there before.
		for range 2 {
			again := r.request(pl, c, nil, nil)
			if again.problem != nil || again.untried || !again.sawText {
				r.undecided(pl.pattern, problem{title: "a wrong code opened something once, and not again", status: out.status,
					reason: "it may be the right code of another object; let New return longer codes, or let the page show the marker"}, c.name)
				return codeSaid, ""
			}
		}
	}
	return codeOpened, provenByShows
}

func (l *linkRun) report() {
	r, p, object := l.r, l.pl.pattern, l.pl.link.object
	repeat := func(what string) string {
		return p.String() + ", with " + what + " in place of the code of a fresh " + object + " (codes and credentials omitted)"
	}
	if t := &l.found; len(t.codes) > 0 {
		f := proven(withoutRightCode, p.String())
		advice := "Refuse when the code cannot be read, and compare it with hmac.Equal"
		if !slices.ContainsFunc(t.codes, func(w wrongCode) bool { return w != noCode && w != emptyCode }) {
			advice = "Refuse when there is no code"
		}
		if slices.Equal(t.codes, []wrongCode{garbledStart}) {
			advice += ". If the text begins with a part that is no secret, such as a title, let New return that part under another name"
		}
		with := "the first of them"
		if !strings.HasPrefix(t.names(), string(t.by)) {
			with = string(t.by)
		}
		f.what, f.byShows = append(f.what, t.did...), t.how == provenByShows
		f.advised, f.evidence = true, "it opens with: "+t.names()+". With "+with+", "+t.how+". "+advice
		for _, w := range t.codes {
			f.what = append(f.what, string(w))
		}
		f.repeat = repeat("one of these")
		t.report(r, f)
	}
	if t := &l.foreign; len(t.codes) > 0 {
		f := proven(foreignCode, p.String())
		f.what, f.byShows = t.did, t.how == provenByShows
		f.advised, f.evidence = true, t.how+", and every other wrong code was refused. Check that the code belongs to this "+object
		f.repeat = repeat("the code of another " + object)
		t.report(r, f)
	}
	if t := &l.failed; len(t.codes) > 0 {
		t.report(r, finding{verdict: inconclusive, route: p.String(), title: "the attack with a wrong code ended in an error",
			evidence: "a server error, a timeout or a rate limit is not a refusal; this was with: " + t.names()})
	}
	if t := &l.unclear; len(t.codes) > 0 {
		t.report(r, finding{verdict: inconclusive, route: p.String(), title: "cannot tell success from refusal",
			evidence: "with a wrong code, the answer is not an error, and it is neither the login page nor one of Spec.Refusals; it may hold data without the marker. " +
				"Set Request.Shows to a text that only the right code brings. This was with: " + t.names()})
	}
}

// storedWithCode opens the page with the right code as somebody who is signed in. It may greet them,
// and then a browser must not keep it.
func (r *runner) storedWithCode(pl plan, visitor success) {
	p := pl.pattern
	if out := visitor.out; storable(out.status, out.header) && !noStore(out.header) && r.spec.skipReason(NoStore) == "" {
		note(&r.report.linkStored, p.String())
	}
	a := &r.spec.Actors[0]
	out := r.request(pl, cell{name: a.Name, owner: visitor.cell.owner, allowed: true}, nil, nil)
	if out.problem == nil && cannotJudge(out.status) {
		out.problem = failedFor("a page that somebody who is signed in opens with the code", out.status)
	}
	if out.problem != nil {
		r.undecided(p, *out.problem, a.Name)
		return
	}
	if storable(out.status, out.header) && personal(true, []success{visitor}, a, out.params, out.exchange) {
		r.answers.count(NoStore, noStore(out.header), p.String(), out.status)
	}
}
