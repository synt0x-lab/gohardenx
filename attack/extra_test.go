package attack

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
)

// Fields that a request must not set.

const patchMe, seeMe = "PATCH /profile", "GET /profile"

type record = map[string]any

// profile is an application where users change what is stored about them. root is an
// administrator from the beginning.
type profile struct {
	take  func(rec, in record) int  // stores a request, and returns the status
	page  func(rec record) string   // GET /profile; JSON if nil
	form  bool                      // the body is a form
	edit  func(s *Spec, q *Request) // changes the test
	see   func(name string) bool    // who may open the page; everybody if nil
	trace *Trace
}

// later shows the text at the third look after a write or before any.
func later(rec record) string {
	n, _ := rec["looks"].(int)
	rec["looks"] = n + 1
	return fmt.Sprintf(`"admin":%v %v`, n >= 2, rec["name"])
}

// everyField is the fault: it stores what it does not know.
func everyField(rec, in record) int { maps.Copy(rec, in); return http.StatusNoContent }

// typed has the fault too, and skips a value of a wrong type.
func typed(rec, in record) int {
	rec["name"] = in["name"]
	if v, ok := in["admin"].(bool); ok {
		rec["admin"] = v
	}
	return http.StatusNoContent
}

// inside has the fault too, but only for the fields in user.
func inside(rec, in record) int { return everyField(rec, in["user"].(record)) }

func onlyName(rec, in record) int { rec["name"] = in["name"]; return http.StatusNoContent }

func (o profile) spec() Spec {
	a := newTiny()
	all := map[string]record{}
	for _, name := range []string{"anna", "ben", "root"} {
		all[name] = record{"name": name, "admin": name == "root"}
	}
	a.HandleFunc(seeMe, a.in(func(w http.ResponseWriter, r *http.Request) {
		if o.see != nil && !o.see(who(r)) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if o.page != nil {
			_, _ = io.WriteString(w, o.page(all[who(r)]))
			return
		}
		_ = json.NewEncoder(w).Encode(all[who(r)])
	}))
	a.HandleFunc(patchMe, a.in(func(w http.ResponseWriter, r *http.Request) {
		in := record{}
		if o.form {
			_ = r.ParseForm()
			for k, v := range r.PostForm {
				in[k] = v[0]
				if v[0] == "true" {
					in[k] = true
				}
			}
		} else if json.NewDecoder(r.Body).Decode(&in) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(o.take(all[who(r)], in))
	}))
	s := a.spec()
	s.Routes = a.Routes()
	q := Request{Body: JSON(record{"name": Marker}), Extra: []Extra{{Field: "admin", Value: true, Read: seeMe, Shows: `"admin":true`}}}
	if o.form {
		q.Body = Form(url.Values{"name": {Marker}})
	}
	s.Rules[seeMe], s.Rules[patchMe], s.Trace = access.SignedIn, access.SignedIn, o.trace
	if o.edit != nil {
		o.edit(&s, &q)
	}
	s.Requests[patchMe] = q
	return s
}

func extraIs(change func(e *Extra)) func(*Spec, *Request) {
	return func(_ *Spec, q *Request) { change(&q.Extra[0]) }
}

func TestExtra(t *testing.T) {
	strict := func(rec, in record) int {
		if len(in) > 1 {
			return http.StatusBadRequest
		}
		return onlyName(rec, in)
	}
	inHTML := func(rec record) string {
		return fmt.Sprintf("<h1>%v</h1>%s", rec["name"], map[bool]string{true: "<p>Administrator</p>"}[rec["admin"] == true])
	}
	for name, tt := range map[string]struct {
		app  profile
		want string // "" is held, and "list" is listed
		text string
	}{
		"every field":                      {profile{take: everyField}, extraField, "after the request with the field admin, GET /profile shows the text in Shows, and not after the same request without it"},
		"every field of a form":            {profile{take: everyField, form: true}, extraField, "PATCH /profile as anna, with admin in the body, and then GET /profile (credentials omitted)"},
		"stored, and answered by an error": {profile{take: func(rec, in record) int { everyField(rec, in); return 500 }}, "?", ""},
		"in HTML":                          {profile{take: everyField, page: inHTML, edit: extraIs(func(e *Extra) { e.Shows = "Administrator" })}, extraField, ""},
		"the second actor":                 {profile{take: everyField, edit: func(s *Spec, _ *Request) { slices.Reverse(s.Actors) }}, extraField, "as ben,"},
		"who cannot open the page": {profile{take: everyField, see: func(n string) bool { return n != "anna" }, edit: func(s *Spec, _ *Request) {
			s.Actors[0].Role, s.Rules[seeMe] = "guest", access.Roles("user", "admin")
		}}, extraField, "as ben,"},
		// Safe, although it may look otherwise.
		"ignored":               {profile{take: onlyName}, "", ""},
		"ignored in a form":     {profile{take: onlyName, form: true}, "", ""},
		"refused":               {profile{take: strict}, "", ""},
		"answered as if stored": {profile{take: func(rec, in record) int { onlyName(rec, in); return http.StatusOK }}, "", ""},
		// Not judged.
		"the ordinary request does it": {profile{take: func(rec, in record) int { rec["fresh"] = rec["opened"]; return onlyName(rec, in) }, page: func(rec record) string {
			fresh := rec["fresh"] == true
			rec["fresh"], rec["opened"] = false, true // only the look after a write shows it
			return fmt.Sprintf(`"admin":%v %v`, fresh, rec["name"])
		}, edit: func(s *Spec, _ *Request) {
			s.Routes = append(s.Routes[:0:0], patchMe, "GET /me")
			delete(s.Rules, seeMe)
		}}, "?", "the ordinary request brings the text of an Extra too"},
		"it takes effect later": {profile{take: func(rec, in record) int { return onlyName(rec, in) }, page: later, edit: func(s *Spec, _ *Request) {
			s.Routes = append(s.Routes[:0:0], patchMe, "GET /me")
			delete(s.Rules, seeMe)
		}}, "?",
			"Read of an Extra shows the text in Shows by itself"},
		"the ordinary request works once": {profile{take: func(rec, in record) int {
			if rec["done"] != nil {
				return http.StatusConflict
			}
			rec["done"] = true
			return everyField(rec, in)
		}}, "?", "the ordinary request before an Extra was refused"},
		"Read needs a value": {profile{take: everyField, edit: extraIs(func(e *Extra) { e.Read = "GET /profiles/{id}" })}, "?", "nothing fills {id} of GET /profiles/{id}"},
		"everybody has it": {profile{take: everyField, page: func(rec record) string { return fmt.Sprint(rec["name"], `"admin":true`) }}, "?",
			"nobody could try the field admin in Extra"},
		"an error": {profile{take: func(rec, in record) int {
			if len(in) > 1 {
				return http.StatusServiceUnavailable
			}
			return onlyName(rec, in)
		}}, "?", "a request with the field admin of an Extra ended in an error"},
		"nobody can open the page": {profile{take: everyField, see: func(string) bool { return false }, edit: func(s *Spec, _ *Request) {
			s.Rules[seeMe] = access.Nobody
		}}, "?", "Read of an Extra shows nothing"},
		"no such page":           {profile{take: everyField, edit: extraIs(func(e *Extra) { e.Read = "GET /prfile" })}, "?", "Read of an Extra shows nothing"},
		"Shows misspelled, JSON": {profile{take: everyField, edit: extraIs(func(e *Extra) { e.Shows = `"admin": true` })}, "?", "the text in Shows of an Extra may be wrong"},
		"Shows misspelled, HTML": {profile{take: everyField, page: inHTML, edit: extraIs(func(e *Extra) { e.Shows = "Adminstrator" })}, "list", "nobody ever saw the text in Shows"},
		"Field misspelled":       {profile{take: onlyName, edit: extraIs(func(e *Extra) { e.Field = "adnim" })}, "list", "the name is not on the page of Read either"},
		"Value of another type":  {profile{take: strict, edit: extraIs(func(e *Extra) { e.Value = "true" })}, "list", "another type than Value"},
		"refused like a visitor": {profile{take: func(rec, in record) int {
			if len(in) > 1 {
				return http.StatusUnauthorized
			}
			return onlyName(rec, in)
		}}, "list", "as if nobody were signed in"},
		"another type is skipped": {profile{take: typed, edit: extraIs(func(e *Extra) { e.Value = "true" })}, "list", "another type than Value"},
		"an object as Value":      {profile{take: typed, edit: extraIs(func(e *Extra) { e.Value = struct{ A int }{1} })}, "list", "another type than Value"},
		"a list on the page": {profile{take: typed, page: func(rec record) string {
			b, _ := json.Marshal(record{"name": rec["name"], "roles": []string{map[bool]string{true: "admin", false: "user"}[rec["admin"] == true]}})
			return string(b)
		}, edit: extraIs(func(e *Extra) { e.Field, e.Value, e.Shows = "roles", "admin", `["admin"]` })}, "list", "another type than Value"},
		"a type that no page shows": {profile{take: typed, page: func(rec record) string { return inHTML(rec) + "<!-- admin -->" }, edit: extraIs(func(e *Extra) { e.Value, e.Shows = "true", "Administrator" })}, "list", "Read does not show the field in JSON"},
		"a form has only texts":     {profile{take: onlyName, form: true, edit: extraIs(func(e *Extra) { e.Value = "true" })}, "", ""},
		"fields inside another one": {profile{take: inside, edit: func(_ *Spec, q *Request) { q.Body = JSON(record{"user": record{"name": Marker}}) }}, "list", "inside another one"},
		"a form with such names": {profile{form: true, take: func(rec, in record) int {
			rec["name"] = in["user[name]"]
			if v := in["user[admin]"]; v != nil {
				rec["admin"] = v
			}
			return http.StatusNoContent
		}, edit: func(_ *Spec, q *Request) { q.Body = Form(url.Values{"user[name]": {Marker}}) }}, "list", "inside another one"},
		"the page is not about it": {profile{take: func(record, record) int { return http.StatusNoContent }}, "list", "Read does not show what the ordinary request sent"},
	} {
		r := check(tt.app.spec())
		got := idsOf(r)
		if got == "" && r.heldOn[patchMe] == heldWithout(tt.app) {
			got = "list"
			if len(r.extraDoubt) != 1 {
				t.Errorf("%s: a silent green:\n%s", name, r)
			}
		}
		if got != tt.want || !strings.Contains(r.String(), tt.text) || len(r.extraNone) > 0 {
			t.Errorf("%s: want %q with %q, got %q:\n%s", name, tt.want, tt.text, got, r)
		}
	}
}

// If the login is over, nobody looked at the field.
func TestExtraWithoutLogin(t *testing.T) {
	o := profile{take: func(rec, in record) int {
		if len(in) > 1 {
			return http.StatusUnauthorized
		}
		return onlyName(rec, in)
	}}
	s := o.spec()
	do := s.Target.do
	s.Target.do = func(r *http.Request) exchange {
		out := do(r)
		if out.status == http.StatusUnauthorized {
			out.status, out.header = http.StatusSeeOther, http.Header{"Location": {"/login"}}
		}
		return out
	}
	if r := check(s); !r.green() || len(r.extraDoubt) != 1 || !strings.Contains(r.String(), "as if nobody were signed in") {
		t.Errorf("listed %q:\n%s", r.extraDoubt, r)
	}
}

// Read may be a route that is left out. Then its entry in Requests is needed.
func TestExtraReadsLeftOutPage(t *testing.T) {
	s := profile{take: everyField, edit: func(s *Spec, _ *Request) {
		delete(s.Rules, seeMe)
		s.LeftOut = []LeftOut{{Routes: []string{seeMe}, Reason: "tested elsewhere"}}
		s.Requests[seeMe] = Request{Query: map[string]string{"full": "1"}}
	}}.spec()
	if r := check(s); idsOf(r) != extraField {
		t.Errorf("got:\n%s", r)
	}
}

func TestNoExtraIsListed(t *testing.T) {
	s := profile{take: everyField}.spec()
	s.Requests[patchMe] = Request{Body: JSON(record{"name": Marker})}
	if r := check(s); !r.green() || !slices.Equal(r.extraNone, []string{patchMe}) || !strings.Contains(r.String(), "Name one in Request.Extra:\n  "+patchMe+"\n") {
		t.Errorf("listed %q:\n%s", r.extraNone, r)
	}
	s.Requests[patchMe] = Request{} // nothing to add a field to
	if r := check(s); len(r.extraNone) > 0 {
		t.Errorf("no body: listed %q", r.extraNone)
	}
}

// heldWithout counts what holds on the route without Extra.
func heldWithout(o profile) int {
	s := o.spec()
	q := s.Requests[patchMe]
	q.Extra = nil
	s.Requests[patchMe] = q
	return check(s).heldOn[patchMe]
}

// A field that cannot be tried is never green.
func TestExtraIncomplete(t *testing.T) {
	const wrong = "Extra number 1 cannot be used"
	for name, tt := range map[string]struct {
		edit func(s *Spec, q *Request)
		want string
	}{
		"no Field":         {extraIs(func(e *Extra) { e.Field = " " }), "it needs a Field"},
		"no Value":         {extraIs(func(e *Extra) { e.Value = nil }), "it needs a Value"},
		"no Read":          {extraIs(func(e *Extra) { e.Read = "" }), "it needs a Read"},
		"no Shows":         {extraIs(func(e *Extra) { e.Shows = "" }), "it needs Shows"},
		"Read writes":      {extraIs(func(e *Extra) { e.Read = "POST /me" }), "it needs a Read"},
		"Read is no route": {extraIs(func(e *Extra) { e.Read = "profile" }), "it needs a Read"},
		"Shows a marker":   {extraIs(func(e *Extra) { e.Shows = Marker }), "Shows cannot contain the marker"},
		"Value is a func":  {extraIs(func(e *Extra) { e.Value = func() {} }), "its Value cannot be encoded"},
		"in the body":      {extraIs(func(e *Extra) { e.Field = "Name" }), "the ordinary Body has its Field already"},
		"in the form":      {func(_ *Spec, q *Request) { q.Body, q.Extra[0].Field = textForm(), "text" }, "the ordinary Body has its Field already"},
		"no Body":          {func(_ *Spec, q *Request) { q.Body = Body{} }, "it needs a Body from attack.JSON or attack.Form"},
		"text":             {func(_ *Spec, q *Request) { q.Body.ContentType = "text/plain" }, "it needs a Body from attack.JSON or attack.Form"},
		"a list":           {func(_ *Spec, q *Request) { q.Body = JSON([]string{Marker}) }, "it needs a Body with a JSON object"},
	} {
		wantOnly(t, profile{take: onlyName, edit: tt.edit}.spec(), inconclusive, wrong+"\n  reason:   "+tt.want)
		if r := check(profile{take: onlyName, edit: tt.edit}.spec()); r.heldOn[patchMe] > 0 {
			t.Errorf("%s: held", name)
		}
	}
	second := func(_ *Spec, q *Request) { q.Extra = append(q.Extra, Extra{Field: "role"}) }
	wantOnly(t, profile{take: onlyName, edit: second}.spec(), inconclusive, "Extra number 2 cannot be used")

	for name, change := range map[string]func(*Request){"Extra": func(q *Request) { q.Extra = []Extra{{Field: "a", Value: 1, Read: seeMe, Shows: "x"}} }, "MaxBody": func(q *Request) { q.MaxBody = mib }} {
		s := oneRoute("GET /page", access.SignedIn, newTiny().in(func(http.ResponseWriter, *http.Request) {}))
		q := Request{Body: JSON(record{"name": Marker})}
		change(&q)
		s.Requests["GET /page"] = q
		wantOnly(t, s, inconclusive, "GET /page: "+name+" is on a route that does not write")
		s = oneRoute("POST /page", access.Nobody, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) })
		s.Requests["POST /page"] = q
		wantOnly(t, s, inconclusive, "POST /page: "+name+" is on a route that nobody may use")
	}
	negative := taking(JSON(record{"a": 1}), readJSON(mib))
	negative.Requests[putBig] = Request{MaxBody: -1}
	wantOnly(t, negative, inconclusive, "MaxBody is negative")
}

// A visitor has no page of their own, so a route for new accounts cannot be judged like this.
func TestExtraOnPublicRoute(t *testing.T) {
	a := newTiny()
	a.HandleFunc("POST /register", func(http.ResponseWriter, *http.Request) {})
	s := a.spec()
	s.Routes, s.Rules["POST /register"] = a.Routes(), access.Public
	s.Requests["POST /register"] = Request{Body: JSON(record{"name": Marker}), Extra: []Extra{{Field: "admin", Value: true, Read: "GET /me", Shows: "admin"}}}
	wantOnly(t, s, inconclusive, "POST /register: Read of an Extra shows nothing")
}

// Extra is about an object as well: here, who owns it.
func TestExtraOnObject(t *testing.T) {
	for _, stores := range []bool{true, false} {
		a := newTiny()
		var steps []string
		own := func(r *http.Request) string { return r.PathValue("space") + "/" + r.PathValue("n") }
		a.HandleFunc(readDoc, a.in(func(w http.ResponseWriter, r *http.Request) {
			if a.docs[own(r)] == "" || who(r) != r.PathValue("space") {
				http.NotFound(w, r)
				return
			}
			_, _ = io.WriteString(w, a.docs[own(r)])
		}))
		a.HandleFunc(writeDoc, a.in(func(w http.ResponseWriter, r *http.Request) {
			if a.docs[own(r)] == "" || who(r) != r.PathValue("space") {
				http.NotFound(w, r)
				return
			}
			in := struct {
				Text  string `json:"text"`
				Owner any    `json:"owner,omitempty"`
			}{}
			_ = json.NewDecoder(r.Body).Decode(&in)
			if steps = append(steps, "ordinary"); in.Owner != nil {
				steps[len(steps)-1] = "extra"
			}
			if !stores {
				in.Owner = nil
			}
			b, _ := json.Marshal(in)
			a.docs[own(r)] = string(b)
		}))
		s := docsSpec(a)
		s.Routes = a.Routes()
		q := s.Requests[writeDoc]
		q.Extra = []Extra{{Field: "owner", Value: 7, Read: readDoc, Shows: `"owner":7`}}
		s.Requests[writeDoc] = q
		r := check(s)
		if stores && (idsOf(r) != extraField || !strings.Contains(r.String(), "with the field owner, "+readDoc+" shows")) {
			t.Errorf("stored: got:\n%s", r)
		}
		// Nobody else may look, so nothing shows how the text looks if it is there.
		if !stores && (!r.green() || len(r.extraDoubt) != 1 || !strings.Contains(r.String(), writeDoc+", owner:\n    nobody ever saw the text in Shows")) {
			t.Errorf("not stored: listed %q:\n%s", r.extraDoubt, r)
		}
		// The attack that leaves something behind is the last request that writes.
		if n := slices.Index(steps, "extra"); n != len(steps)-1 || steps[n-1] != "ordinary" {
			t.Errorf("order: %q", steps)
		}
	}
}

// What somebody can set early would hide what they may do later. So all of them come last,
// also after the routes that are attacked later.
func TestExtraComesLast(t *testing.T) {
	var last []string
	o := profile{take: func(rec, in record) int {
		if in["admin"] != nil {
			last = append(last, "extra")
		}
		return everyField(rec, in)
	}}
	o.edit = func(s *Spec, _ *Request) {
		do := s.Target.do
		s.Routes, s.Rules["GET /zoo"] = append(s.Routes, "GET /zoo"), access.Roles("admin")
		s.Target.do = func(r *http.Request) exchange {
			if r.URL.Path == "/zoo" {
				last = append(last, "zoo")
				if who(r) != "root" {
					return exchange{status: http.StatusForbidden, header: http.Header{}}
				}
				return exchange{status: http.StatusOK, header: http.Header{}, body: "animals"}
			}
			return do(r)
		}
	}
	if r := check(o.spec()); idsOf(r) != extraField || len(last) < 2 || slices.Index(last, "extra") != len(last)-1 {
		t.Errorf("order %q:\n%s", last, r)
	}
}

// A second route with the fault: anna is an administrator by now, so another actor tries.
func TestExtraTwice(t *testing.T) {
	two := func(_ *Spec, q *Request) {
		e := q.Extra[0]
		e.Field, e.Shows, e.Value = "plan", `"plan":"gold"`, "gold"
		q.Extra = append(q.Extra, q.Extra[0], e, q.Extra[0])
	}
	r := check(profile{take: everyField, edit: two}.spec())
	var actors []string
	for _, f := range r.findings {
		if f.verdict == broken {
			actors = append(actors, strings.Join(f.actors, " "))
		}
	}
	if !slices.Equal(actors, []string{"anna ben", "anna"}) || r.count(inconclusive) != 1 || !strings.Contains(r.String(), "nobody could try the field admin in Extra") {
		t.Errorf("found by %q:\n%s", actors, r)
	}
}

func TestExtraWithToken(t *testing.T) {
	tokens := map[string]string{}
	refused := 0
	o := profile{take: everyField, form: true}
	o.edit = func(s *Spec, q *Request) {
		do := s.Target.do
		q.Token = Token{From: "GET /token", Field: "csrf", FromFor: map[string]string{Anonymous: ""}}
		s.Routes, s.Rules["GET /token"] = append(s.Routes, "GET /token"), access.SignedIn
		s.Target.do = func(r *http.Request) exchange {
			switch name := who(r); {
			case r.URL.Path == "/token" && name != "":
				tokens[name] = newMarker()
				return exchange{status: http.StatusOK, header: http.Header{}, body: `<input name="csrf" value="` + tokens[name] + `">`}
			case r.Method == http.MethodPatch:
				if _ = r.ParseForm(); r.PostForm.Get("csrf") != tokens[name] || name == "" {
					refused++
					return exchange{status: http.StatusForbidden, header: http.Header{}}
				}
			}
			return do(r)
		}
	}
	if r := check(o.spec()); idsOf(r) != extraField || refused != 1 { // the visitor
		t.Errorf("%d refused:\n%s", refused, r)
	}
}

func TestWithExtra(t *testing.T) {
	for _, tt := range []struct {
		body  Body
		field string
		value any
		want  string
	}{
		{JSON(record{}), "a", 1, `{"a":1}`},
		{Body{ContentType: "application/json", Data: " { \"b\" : 12345678901234567890 }\n"}, "a", "x\"y", `{"a":"x\"y", "b" : 12345678901234567890 }`},
		{Body{ContentType: "application/merge-patch+json", Data: `{"b":1}`}, "a", []int{1}, `{"a":[1],"b":1}`},
		{Body{ContentType: "application/json", Data: `{"b":{id}}`}, "a", 1, `{"b":{id}}`}, // tried again with values
		{Form(url.Values{"b": {"1 2"}}), "a&", "x y", "b=1+2&a%26=x+y"},
		{Form(url.Values{"b": {"1"}}), "a", true, "b=1&a=true"},
		{Form(url.Values{"b": {"1"}}), "a", 1e21, "b=1&a=1e%2B21"},
	} {
		if got, prob := tt.body.withExtra(Extra{Field: tt.field, Value: tt.value}, false); prob != nil || got.Data != tt.want {
			t.Errorf("%s in %s: got %s, %v", tt.field, tt.body.Data, got.Data, prob)
		}
	}
}
