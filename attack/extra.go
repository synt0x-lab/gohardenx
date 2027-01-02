package attack

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// Fields that a request must not be able to set. gohardenx does not guess them: most fields
// that a page shows are ones that the user may change.

// invalidLimits checks Extra and MaxBody before anything is sent.
func (pl plan) invalidLimits() *problem {
	p, q := pl.pattern, pl.request
	nobody, _ := forNobody(pl.rule)
	used := map[string]bool{"Extra": len(q.Extra) > 0, "MaxBody": q.MaxBody != 0}
	for _, name := range sortedKeys(used) {
		switch {
		case !used[name]:
		case !p.writes():
			return &problem{title: name + " is on a route that does not write", reason: "it is about the body of a request, so it belongs to a route with POST, PUT, PATCH or DELETE"}
		case nobody:
			return &problem{title: name + " is on a route that nobody may use", reason: "it needs somebody who may send the ordinary request"}
		}
	}
	if q.MaxBody < 0 {
		return &problem{title: "MaxBody is negative", reason: "it is a number of bytes"}
	}
	for i, e := range q.Extra {
		fail := func(reason string) *problem {
			return &problem{title: fmt.Sprintf("Extra number %d cannot be used", i+1), reason: reason}
		}
		read, err := parsePattern(e.Read)
		switch _, bad := json.Marshal(e.Value); {
		case strings.TrimSpace(e.Field) == "":
			return fail("it needs a Field")
		case e.Value == nil:
			return fail("it needs a Value")
		case bad != nil:
			return fail("its Value cannot be encoded")
		case err != nil || read.method != http.MethodGet:
			return fail("it needs a Read, which is a route with GET, such as \"GET /me\"")
		case strings.TrimSpace(e.Shows) == "":
			return fail("it needs Shows, a text that Read contains only if the field was set")
		case strings.Contains(e.Shows, Marker):
			return fail("Shows cannot contain the marker, because the ordinary fields may hold it too")
		case q.Body.kind() == otherBody:
			return fail("it needs a Body from attack.JSON or attack.Form")
		}
		if _, prob := q.Body.withExtra(e, false); prob != nil {
			return fail(prob.reason)
		}
	}
	return nil
}

// planExtra puts the attack off until the end, because the user may keep more rights.
func (r *runner) planExtra(pl plan, got []success) {
	q := pl.request
	if len(q.Extra) == 0 && strings.TrimSpace(q.Body.Data) != "" {
		note(&r.report.extraNone, pl.pattern.String())
	}
	if len(got) == 0 {
		return // a finding says that nobody got through
	}
	for _, e := range q.Extra {
		r.later = append(r.later, func() { r.attackExtra(pl, got, e) })
	}
}

// extraRound is one request, with what Read showed before and after it.
type extraRound struct {
	before, after, answer exchange
	values                Params   // for Read
	marker                string   // sent in the body
	lost                  *problem // Read answered before the request, and refused after it
}

// accepted reports whether the answer looks like a success.
func (r *runner) accepted(x extraRound) bool {
	return x.answer.status < 400 && !r.redirectsToLogin(outcome{exchange: x.answer})
}

// attackExtra sends the ordinary request, and then the same with the field. Only the second
// one may bring the text in Shows, or give to somebody else what was sent.
func (r *runner) attackExtra(pl plan, got []success, e Extra) {
	p := pl.pattern
	field := oneLine(e.Field)
	report := func(prob problem, actor string) { r.undecided(p, prob, actor) }
	why := &problem{title: "nobody could try the field " + field + " in Extra",
		reason: "Read shows the text in Shows to everybody who may use the route, before the field is sent; the ordinary request may set it"}
	who := ""
	for _, g := range got {
		c := g.cell
		plain, prob := r.roundOfExtra(pl, c, e, false)
		if prob != nil {
			why, who = prob, c.name // perhaps another actor can
			continue
		}
		if plain.before.contains(e.Shows) {
			continue
		}
		if plain.after.contains(e.Shows) { // it may be true of this actor anyway, such as the own name
			why, who = &problem{title: "the ordinary request brings the text of an Extra too",
				reason: "Shows must be a text that only the field " + field + " brings"}, c.name
			continue
		}
		with, prob := r.roundOfExtra(pl, c, e, true)
		switch {
		case prob != nil:
			report(*prob, c.name)
		case with.before.contains(e.Shows):
			report(problem{title: "Read of an Extra shows the text in Shows by itself", reason: "it was there before the request with the field " + field}, c.name)
		case with.after.contains(e.Shows):
			f := proven(extraField, p.String())
			f.evidence = "after the request with the field " + field + ", " + oneLine(e.Read) + " shows the text in Shows, and not after the same request without it"
			f.what = []string{"the field " + field}
			f.repeat = p.String() + " as " + c.name + ", with " + field + " in the body, and then " + oneLine(e.Read) + " (credentials omitted)"
			r.report.add(f, c.name, "", with.answer.status)
		case cannotJudge(with.answer.status):
			report(*failedFor("a request with the field "+field+" of an Extra", with.answer.status), c.name)
		case e.storedIn(with.after.body) && !e.storedIn(with.before.body) && !e.storedIn(plain.after.body):
			report(problem{title: "the text in Shows of an Extra may be wrong",
				reason: "after the request, Read shows the field " + field + " with the Value, but not the text in Shows"}, c.name)
		default:
			others := r.othersRead(c, e, with.values)
			doubt, done := r.passedOn(pl, c, e, plain, with, others)
			switch {
			case done:
				return
			case with.lost != nil:
				report(*with.lost, c.name)
				return
			case doubt == "":
				doubt = r.doubtExtra(pl.request.Body, e, plain, with, others)
			}
			if doubt != "" {
				note(&r.report.extraDoubt, p.String()+", "+field+":\n    "+doubt)
				return
			}
			r.report.hold(p.String(), false)
		}
		return
	}
	report(*why, who)
}

// othersRead opens Read as every other actor. Who may not see it has an empty page.
func (r *runner) othersRead(c cell, e Extra, values Params) map[string]exchange {
	out := map[string]exchange{}
	for _, a := range r.spec.Actors {
		if a.Name == c.name {
			continue
		}
		if res, prob := r.readExtra(a.Name, e, values); prob == nil {
			out[a.Name] = res
		}
	}
	return out
}

// passedOn finds a field that decides whose the thing is, such as its owner. The sender does
// not see the text in Shows then, because the thing is on the page of somebody else. The
// marker in the body tells: with the field, another actor sees it, and never without. It is
// done if there is a finding. Otherwise doubt says why this is not held.
func (r *runner) passedOn(pl plan, c cell, e Extra, plain, with extraRound, others map[string]exchange) (doubt string, done bool) {
	p, field, read := pl.pattern, oneLine(e.Field), oneLine(e.Read)
	var sees []string
	for _, name := range sortedKeys(others) {
		if others[name].contains(with.marker) && !others[name].contains(plain.marker) { // not a page that shows everything
			sees = append(sees, name)
		}
	}
	gone := plain.after.contains(plain.marker) && !with.after.contains(with.marker) && r.accepted(with)
	if !gone && len(sees) == 0 {
		return "", false
	}
	// A page that only shows some things, or the newest one, can look like that by chance.
	always := gone
	rounds := func() int {
		if always { // four pages must fit by chance, and not two
			return surely / 2
		}
		return surely
	}
	open := func() bool { return always || len(sees) > 0 }
	for round := 1; round <= rounds() && open(); round++ {
		for i := range 2 {
			if !open() {
				break
			}
			extra := (i+round)%2 == 0 // the order alternates
			x, prob := r.roundOfExtra(pl, c, e, extra)
			if prob == nil && cannotJudge(x.answer.status) {
				prob = failedFor("a request with the field "+field+" of an Extra", x.answer.status)
			}
			if prob != nil || x.marker == "" {
				if !gone {
					return "another actor saw what was sent with it, and that could not be repeated. Look at it once yourself", false
				}
				r.undecided(p, problem{title: "what was sent with the field " + field + " of an Extra is gone, and that could not be repeated",
					reason: read + " showed it to the sender without the field, and not with it. Look yourself who has it now"}, c.name)
				return "", true
			}
			if x.after.contains(x.marker) == extra {
				always = false
			}
			now := r.othersRead(c, e, x.values)
			sees = slices.DeleteFunc(sees, func(name string) bool { return now[name].contains(x.marker) != extra })
		}
	}
	if len(sees) > 0 {
		f := proven(extraField, p.String())
		f.evidence = "with the field " + field + ", " + read + " shows what the request sent to " + strings.Join(sees, ", ") + ", and never without it"
		for _, name := range sees {
			f.what = append(f.what, "the field "+field+", for "+name)
		}
		if always {
			f.evidence += ". The sender no longer sees it"
		}
		f.repeat = p.String() + " as " + c.name + ", with " + field + " in the body, and then " + read + " as " + sees[0] + " (credentials omitted)"
		r.report.add(f, c.name, "", with.answer.status)
		return "", true
	}
	switch {
	case !gone:
		return "", false
	case !always:
		return "Read does not always show what was sent, so it proves nothing", false
	case with.lost == nil && with.answer.status != plain.answer.status:
		return fmt.Sprintf("the answer was %d instead of %d, and Read does not show what was sent. So it may have\n    been refused, or somebody else has it now", with.answer.status, plain.answer.status), false
	}
	r.undecided(p, problem{title: "what was sent with the field " + field + " of an Extra is gone",
		reason: read + " shows it to the sender without the field, and not with it, and no other actor sees it either. Somebody else may have it now; if Value says who, use one of Actors"}, c.name)
	return "", true
}

// roundOfExtra sends the request once, and looks at Read before and after it.
func (r *runner) roundOfExtra(pl plan, c cell, e Extra, with bool) (out extraRound, prob *problem) {
	clear(r.alive)
	created, prob := r.create(pl, c.name, c.owner, newMarker())
	if prob != nil {
		return out, prob
	}
	params, missing := pl.resolve(created)
	if missing != "" {
		return out, &problem{title: "nothing fills {" + missing + "}", reason: "the request with an Extra needs it"}
	}
	if pl.request.Body, prob = pl.request.Body.fill(params); prob != nil {
		return out, prob
	}
	if with {
		if pl.request.Body, prob = pl.request.Body.withExtra(e, true); prob != nil {
			return out, prob
		}
	}
	out.values = maps.Clone(created[pl.primary])
	if out.values == nil {
		out.values = Params{}
	}
	maps.Copy(out.values, params)
	if out.before, prob = r.readExtra(c.name, e, out.values); prob != nil || out.before.contains(e.Shows) {
		return out, prob
	}
	s, prob := r.signIn(c.name, false)
	if prob != nil {
		return out, prob
	}
	s, q, prob := r.withToken(pl, c, s)
	if prob != nil {
		return out, prob
	}
	out.marker = newMarker()
	r.kind = forComparison
	if with {
		r.kind = onExtra
	}
	out.answer, prob = r.send(s, pl.pattern, params, q, out.marker)
	r.kind = ""
	if prob != nil {
		return out, prob
	}
	if status := out.answer.status; !with && (status >= 400 || r.redirectsToLogin(outcome{exchange: out.answer})) {
		return out, &problem{title: "the ordinary request before an Extra was refused", status: status,
			reason: "it worked before, so it may work only once; without it, a refusal of the field would prove nothing"}
	}
	if out.after, prob = r.readExtra(c.name, e, out.values); with && prob != nil && prob.status >= 300 && !cannotJudge(prob.status) {
		out.lost, prob = prob, nil // it may belong to somebody else now
	}
	return out, prob
}

// readExtra opens Read as an actor.
func (r *runner) readExtra(name string, e Extra, known Params) (exchange, *problem) {
	fail := func(reason string, status int) (exchange, *problem) {
		return exchange{}, &problem{title: "Read of an Extra shows nothing", reason: reason, status: status}
	}
	p, _ := parsePattern(e.Read)
	of := plan{pattern: p, request: r.requestFor(p).withoutBody()}
	values := Params{}
	for _, k := range of.keys() {
		if values[k] = known[k]; values[k] == "" {
			values[k] = of.request.Params[k]
		}
		if values[k] == "" && k != Tail {
			return fail("nothing fills {"+k+"} of "+p.String()+"; return it from New, or set Request.Params there", 0)
		}
	}
	s, prob := r.signIn(name, true)
	if prob != nil {
		return exchange{}, prob
	}
	res, prob := r.send(s, p, values, of.request, "")
	if prob == nil && res.status >= 300 {
		return fail(p.String()+" does not answer this actor with a page", res.status)
	}
	return res, prob
}

// doubtExtra says why it proves little that the field had no effect: something may be
// misspelled, or Read may show something else than what the request changes.
func (r *runner) doubtExtra(b Body, e Extra, plain, with extraRound, others map[string]exchange) string {
	if with.answer.status == http.StatusUnauthorized || r.redirectsToLogin(outcome{exchange: with.answer}) {
		return "the request was refused as if nobody were signed in, so nothing looked at the field"
	}
	if b.nests(e.Field) {
		return "the Body has its own fields inside another one, and the field is added outside of it"
	}
	if !plain.after.contains(plain.marker) {
		return "Read does not show what the ordinary request sent, so it may be about something else.\n    Put attack.Marker into the Body, in a field that Read shows"
	}
	pages := []exchange{plain.after, with.after}
	seen := false
	for _, res := range others {
		pages, seen = append(pages, res), seen || res.contains(e.Shows)
	}
	if !seen {
		return "nobody ever saw the text in Shows, so it may be misspelled"
	}
	if !slices.ContainsFunc(pages, func(p exchange) bool { return strings.Contains(strings.ToLower(p.body), strings.ToLower(e.Field)) }) {
		return "the name is not on the page of Read either, so it may be misspelled"
	}
	if b.kind() == jsonBody { // a form has only texts
		if slices.ContainsFunc(pages, func(p exchange) bool { return e.anotherType(p.body) }) {
			return "Read shows a value of another type than Value, so the application may only have skipped it"
		}
		if !slices.ContainsFunc(pages, func(p exchange) bool { return len(e.valuesIn(p.body)) > 0 }) {
			return "Read does not show the field in JSON, so a Value of the wrong type would not be noticed"
		}
	}
	return ""
}

// nests reports whether the text of the ordinary request is only in fields inside another one,
// such as {"user":{"name":""}} or user[name], where the added field is not.
func (b Body) nests(field string) bool {
	if b.kind() == formBody {
		form, _ := url.ParseQuery(b.Data)
		nested := false
		for name, values := range form {
			if !slices.ContainsFunc(values, func(v string) bool { return strings.Contains(v, Marker) }) {
				continue
			}
			if !strings.ContainsAny(name, "[.") {
				return false
			}
			nested = true
		}
		return nested && !strings.ContainsAny(field, "[.")
	}
	var object map[string]any
	if json.Unmarshal([]byte(b.Data), &object) != nil {
		return false
	}
	for _, v := range object {
		if text, ok := v.(string); ok && strings.Contains(text, Marker) {
			return false
		}
	}
	return strings.Contains(b.Data, Marker)
}

// valuesIn returns the values that a JSON page has under the name of the field.
func (e Extra) valuesIn(page string) []any {
	var all any
	if json.Unmarshal([]byte(page), &all) != nil {
		return nil
	}
	var out []any
	var look func(v any)
	look = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			for name, inside := range v {
				if inside != nil && strings.EqualFold(name, e.Field) {
					out = append(out, inside)
				}
				look(inside)
			}
		case []any:
			for _, inside := range v {
				look(inside)
			}
		}
	}
	look(all)
	return out
}

// value is what JSON makes of Value.
func (e Extra) value() any {
	b, _ := json.Marshal(e.Value) // invalidLimits checked it
	var out any
	_ = json.Unmarshal(b, &out)
	return out
}

func (e Extra) storedIn(page string) bool {
	return slices.ContainsFunc(e.valuesIn(page), func(v any) bool { return fmt.Sprint(v) == fmt.Sprint(e.value()) })
}

func (e Extra) anotherType(page string) bool {
	values := e.valuesIn(page)
	return len(values) > 0 && !slices.ContainsFunc(values, func(v any) bool { return fmt.Sprintf("%T", v) == fmt.Sprintf("%T", e.value()) })
}

// withExtra adds the field. If the body is not filled yet, its keys may make it invalid.
func (b Body) withExtra(e Extra, filled bool) (Body, *problem) {
	fail := func(reason string) (Body, *problem) {
		return b, &problem{title: "an Extra cannot be added to the Body", reason: reason}
	}
	const there = "the ordinary Body has its Field already"
	switch b.kind() {
	case formBody:
		form, err := url.ParseQuery(b.Data)
		if err != nil {
			return fail("the form in the Body is not valid")
		}
		if form.Has(e.Field) {
			return fail(there)
		}
		text, isText := e.value().(string)
		if !isText {
			v, _ := json.Marshal(e.Value)
			text = string(v)
		}
		return b.withField(e.Field, text), nil
	case jsonBody:
		var object map[string]json.RawMessage
		if err := json.Unmarshal([]byte(b.Data), &object); err != nil || object == nil {
			if !filled && len(b.keys()) > 0 {
				return b, nil // it is tried again with values
			}
			return fail("it needs a Body with a JSON object")
		}
		for name := range object {
			if strings.EqualFold(name, e.Field) {
				return fail(there)
			}
		}
		name, _ := json.Marshal(e.Field)
		value, _ := json.Marshal(e.Value)
		added := "{" + string(name) + ":" + string(value)
		if len(object) > 0 {
			added += ","
		}
		b.Data = added + strings.TrimSpace(b.Data)[1:]
		return b, nil
	}
	return fail("it needs a Body from attack.JSON or attack.Form")
}

// withField adds a field to a form, or begins one.
func (b Body) withField(name, value string) Body {
	field := url.QueryEscape(name) + "=" + url.QueryEscape(value)
	if b.Data != "" {
		field = "&" + field
	}
	b.Data += field
	if b.ContentType == "" {
		b.ContentType = formType
	}
	return b
}
