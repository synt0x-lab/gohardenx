package attack

import (
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
)

func data(kind, text string) Body { return Body{ContentType: kind, Data: text} }

func TestBodyFill(t *testing.T) {
	const typeJSON = "application/json"
	values := Params{"id": "12", "text": "a\"b\\c\n{id}é", "float": "-1.5e3", "yes": "true", "obj": `{"a":1}`, "quoted": `"x"`, "space": " 1", "list": "[1]", "plain": "a-b_c.d~1", "raw": "a&b"}
	for _, tt := range []struct {
		body    Body
		want    string
		problem string
	}{
		{data(typeJSON, `{"a": {id}, "b": "{id}", "c":"{text}"}`), `{"a": 12, "b": "12", "c":"a\"b\\c\n{id}é"}`, ""},
		{data(typeJSON+"; charset=utf-8", `[{float},{yes}]`), `[-1.5e3,true]`, ""},
		{data("application/merge-patch+json", `{"a":{id}}`), `{"a":12}`, ""},
		{data("application/merge-patch+json", `{"a":"{text}"}`), `{"a":"a\"b\\c\n{id}é"}`, ""},
		{data(typeJSON, `{"\"{text}": 1}`), `{"\"a\"b\\c\n{id}é": 1}`, ""},
		{data(typeJSON, `{"\"{id}": "\\", "b": {id}}`), `{"\"12": "\\", "b": 12}`, ""},
		{data(typeJSON, `{"a":{obj}}`), "", "is no number"}, {data(typeJSON, `{"a":{quoted}}`), "", "is no number"},
		{data(typeJSON, `{"a":{space}}`), "", "is no number"}, {data(typeJSON, `{"a":{list}}`), "", "is no number"}, {data(typeJSON, `{"a":{text}}`), "", "is no number"},
		{data(typeJSON, `{"a":{id}`), "", `write {"id": {id}} for a number`}, {data(typeJSON, `{"a":"{id}`), "", "not valid JSON"}, {data(typeJSON, `{"a":"{id}\`), "", "not valid JSON"},
		{data(typeJSON, `{"a":1`), `{"a":1`, ""}, // no key, so perhaps on purpose
		{data(typeJSON, `{"a":1,"b":{ "c":2},"d":"{{.Name}} { id } {"}`), `{"a":1,"b":{ "c":2},"d":"{{.Name}} { id } {"}`, ""},
		{JSON(map[string]string{"a": "{text}"}), `{"a":"a\"b\\c\n{id}é"}`, ""},
		{Form(url.Values{"a": {"x {text}"}, "b": {"{id}"}}), "a=x+a%22b%5Cc%0A%7Bid%7D%C3%A9&b=12", ""},
		{data(formType, "{plain}={raw}&x&y=%zz{id}&=1&z=%41"), "a-b_c.d~1=a%26b&x&y=%zz{id}&=1&z=%41", ""},
		{data("text/xml", "<a>{plain}</a>"), "<a>a-b_c.d~1</a>", ""}, {data("text/xml", "<a>{raw}</a>"), "", "can be encoded here"},
		{data("", "{id}"), "12", ""}, {data("multipart/form-data; boundary=x", "--x {text}"), "", "can be encoded here"},
	} {
		got, prob := tt.body.fill(values)
		if tt.problem != "" {
			if prob == nil || !strings.Contains(prob.title+prob.reason, tt.problem) || strings.Contains(prob.title+prob.reason, "a&b") {
				t.Errorf("%s: want %q, got %v", tt.body.Data, tt.problem, prob)
			}
			continue
		}
		if prob != nil || got.Data != tt.want {
			t.Errorf("%s: got %s, %v", tt.body.Data, got.Data, prob)
		}
	}
	if got := data(typeJSON, `{"{b}":{a},"c":"{b}{1}{d e}{é}"}`).keys(); !slices.Equal(got, []string{"b", "a"}) {
		t.Errorf("keys: %v", got)
	}
}

// The server reads exactly the value, whatever is in it.
func TestBodyValuesArrive(t *testing.T) {
	var got []string
	s := oneRoute("POST /in", access.Public, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Type") == formType {
			got = append(got, r.FormValue("a"), r.FormValue("b"))
		} else {
			var in struct {
				A, B string
				N    json.Number
			}
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				t.Error(err)
			}
			got = append(got, in.A, in.B, in.N.String())
		}
		_, _ = io.WriteString(w, "done")
	})
	letters := []rune("\"\\&=%\n\r\t{}[]<>'+; \x00\x7fab{n}é漢😀\u2028:,/")
	random := rand.New(rand.NewPCG(1, 2))
	for range 300 {
		v := make([]rune, 1+random.IntN(12))
		for i := range v {
			v[i] = letters[random.IntN(len(letters))]
		}
		value, n := string(v), fmt.Sprint(random.IntN(1e6))
		for _, body := range []Body{
			Form(url.Values{"a": {"{v}"}, "b": {"x{v}&{n}"}}),
			{ContentType: "application/json", Data: `{"a":"{v}","b":"x{v}&{n}","n":{n}}`},
		} {
			got = nil
			s.Requests["POST /in"] = Request{Body: body, Params: Params{"v": value, "n": n}, Shows: "done"}
			r := check(s)
			want := []string{value, "x" + value + "&" + n}
			if body.ContentType != formType {
				want = append(want, n)
			}
			if !r.green() || len(got) < len(want) || !slices.Equal(got[:len(want)], want) {
				t.Fatalf("%s with %q: got %q\n%s", body.ContentType, value, got, r)
			}
		}
	}
}

const payDoc = "POST /pay"

// payer has a route that names the document in the body only.
func payer(hole string) Spec {
	a, s := editor("POST")
	a.HandleFunc(payDoc, a.in(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			ID   json.Number
			Text string
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		for key := range a.docs {
			owner, n, _ := strings.Cut(key, "/")
			switch {
			case n != in.ID.String():
			case owner == who(r) || hole == "owner":
				a.docs[key] = in.Text
				return
			case hole == "tells":
				w.WriteHeader(http.StatusForbidden)
				return
			}
		}
		http.NotFound(w, r)
	}))
	s.Routes = []string{"GET /me", "GET /docs/{n}", payDoc}
	delete(s.Rules, editDoc)
	s.Rules[payDoc] = access.Owner("doc")
	s.Requests = map[string]Request{payDoc: {Body: data("application/json", `{"id": {n}, "text": "`+Marker+`"}`)}}
	return s
}

func TestObjectInTheBody(t *testing.T) {
	const foreign, tells = "somebody gets at an object of another user", "a foreign object can be told from a missing one"
	wantTitles(t, "correct", payer(""))
	wantTitles(t, "no check", payer("owner"), foreign)
	wantTitles(t, "tells", payer("tells"), tells)

	// The three conditions without which nothing would be proven.
	missing := func(s Spec, p Params) Spec {
		o := s.Objects["doc"]
		o.Missing = p
		s.Objects["doc"] = o
		s.Rules["GET /docs/{n}"] = access.Owner("doc").RevealsExistence()
		return s
	}
	wantTitles(t, "Missing", missing(payer("tells"), Params{"nn": "999999"}), "Missing does not fit the request")
	s := payer("")
	inner := s.Target.do
	s.Target.do = func(r *http.Request) exchange {
		if r.URL.Path == "/pay" && who(r) != "" {
			return exchange{status: 200, header: http.Header{}, body: "paid"}
		}
		return inner(r)
	}
	s.Requests[payDoc] = Request{Body: data("application/json", `{"id": {m}}`), Params: Params{"m": "1"}, Shows: "paid"}
	if r := check(s); !slices.Contains(titlesOf(r), "the request names no doc") {
		t.Errorf("no key of the object:\n%s", r)
	}
	s = payer("")
	s.Requests[payDoc] = Request{Body: data("application/json", `{"id": {nn}}`)}
	r := wantTitles(t, "typo", s, "nothing fills {nn}")
	if !strings.Contains(r.String(), `set Params: {"nn": "{nn}"}`) {
		t.Errorf("no way out is shown:\n%s", r)
	}
}

const pick = "POST /projects/{p}/pick"

// conflict is how picker refuses a version that does not fit.
var conflict = http.StatusConflict

// picker works on an issue in the body and a project in the path. checks says which of
// them must be the user's own; together says whether they must belong together.
func picker(checks string, together bool, body string) Spec {
	a := newTiny()
	type issue struct{ owner, project, text string }
	issues := map[string]*issue{}
	projects := map[string]string{}
	a.HandleFunc("GET /issues/{i}", a.in(func(w http.ResponseWriter, r *http.Request) {
		if x := issues[r.PathValue("i")]; x != nil && x.owner == who(r) {
			_, _ = io.WriteString(w, x.text)
			return
		}
		http.NotFound(w, r)
	}))
	a.HandleFunc(pick, a.in(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Issue         json.Number
			Text, Version string
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		x, p := issues[in.Issue.String()], r.PathValue("p")
		if x == nil || checks == "project" && projects[p] != who(r) || checks == "issue" && x.owner != who(r) || together && x.project != p {
			http.NotFound(w, r)
			return
		}
		if in.Version != "" && in.Version != "v"+p {
			w.WriteHeader(conflict)
			return
		}
		if checks == "issue" { // works on the project, whose issues belong to somebody else
			for _, y := range issues {
				if y.project == p {
					y.text = in.Text
				}
			}
			return
		}
		x.text = in.Text
	}))
	s := a.spec()
	s.Actors = s.Actors[:2]
	n := 1000
	s.Objects = map[string]Object{"issue": {Read: "GET /issues/{i}", Missing: Params{"p": "9", "i": "9"}, New: func(owner, marker string) (Params, error) {
		n += 2
		p, i := fmt.Sprint(n), fmt.Sprint(n+1)
		projects[p], issues[i] = owner, &issue{owner, p, marker}
		return Params{"p": p, "i": i, "v": "v" + p}, nil
	}}}
	s.Routes = a.Routes()
	s.Rules = access.Rules{"GET /me": access.SignedIn, "GET /issues/{i}": access.Owner("issue"), pick: access.Owner("issue")}
	s.Requests = map[string]Request{pick: {Body: data("application/json", body)}}
	return s
}

func TestMixedIDInTheBody(t *testing.T) {
	const mixed = "an ID of another user is accepted next to an own one"
	const body, versioned = `{"issue": {i}, "text": "` + Marker + `"}`, `{"issue": {i}, "version": "{v}", "text": "` + Marker + `"}`
	wantTitles(t, "correct", picker("project", true, body))
	r := wantTitles(t, "own project, foreign issue", picker("project", false, body), mixed)
	if !strings.Contains(r.String(), "with an own {p} and a foreign {i}") {
		t.Errorf("got:\n%s", r)
	}
	r = wantTitles(t, "foreign project, own issue", picker("issue", false, body), mixed)
	if !strings.Contains(r.String(), "with an own {i} and a foreign {p}") {
		t.Errorf("got:\n%s", r)
	}
	// The version belongs to the project, so the mixed request fails because of it.
	defer func() { conflict = http.StatusConflict }()
	for _, conflict = range []int{http.StatusConflict, http.StatusPreconditionFailed, http.StatusPreconditionRequired} {
		r = wantTitles(t, "version", picker("project", false, versioned))
		if !slices.Contains(r.mixConflict, pick+", an own {p} and a foreign {i} and {v}") || !strings.Contains(r.String(), "was refused with 409, 412 or 428") {
			t.Errorf("%d: the conflict is not listed: %q\n%s", conflict, r.mixConflict, r)
		}
	}
}

func TestNobody(t *testing.T) {
	const undecidedTitle, combined = "cannot tell whether somebody got in where nobody may", "Nobody is combined with something else"
	answer := func(status int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status); _, _ = io.WriteString(w, body) }
	}
	for status, want := range map[int][]string{200: {undecidedTitle}, 302: {undecidedTitle}, 400: {undecidedTitle}, 401: nil, 403: nil, 404: nil, 405: nil, 409: {undecidedTitle}, 410: nil, 422: {undecidedTitle}, 500: {undecidedTitle}} {
		s := oneRoute("GET /old", access.Nobody, answer(status, "x"))
		r := wantTitles(t, fmt.Sprint(status), s, want...)
		if !slices.Equal(r.nobody, []string{"GET /old"}) || !strings.Contains(r.String(), "Nobody may use these, as the rules say. Only one address of each was tried.") {
			t.Errorf("%d: not listed:\n%s", status, r)
		}
	}
	// One actor of all gets in.
	for _, name := range []string{"anna", "root", ""} {
		s := oneRoute("GET /old", access.Nobody, func(w http.ResponseWriter, r *http.Request) {
			if who(r) == name {
				_, _ = io.WriteString(w, "top secret")
				return
			}
			http.NotFound(w, r)
		})
		s.Requests["GET /old"] = Request{Shows: "secret"}
		r := wantTitles(t, name, s, "somebody gets in where nobody may")
		if want := map[bool]string{true: Anonymous, false: name}[name == ""]; !slices.Equal(r.findings[0].actors, []string{want}) || r.findings[0].id != "GHX-ACCESS-08" {
			t.Errorf("want %s:\n%s", want, r)
		}
	}
	// A page of Refusals.
	s := oneRoute("GET /old", access.Nobody, answer(200, "gone for good"))
	s.Refusals = func(string) []Refusal { return []Refusal{{Body: "gone for good"}} }
	wantTitles(t, "refusal", s)

	for name, rule := range map[string]access.Rule{
		"public": access.AnyOf(access.Nobody, access.Public), "other order": access.AnyOf(access.SignedIn, access.Nobody), "role": access.AnyOf(access.Nobody, access.Roles("admin")),
		"object": access.Nobody.On("doc"), "owner": access.AnyOf(access.Nobody, access.Owner("doc")), "WithRole": access.Nobody.WithRole("admin"), "no role": access.Nobody.WithRole(),
		"Param": access.Nobody.Param("n", "doc", "n"), "Reveals": access.Nobody.RevealsExistence(), "twice": access.AnyOf(access.Nobody, access.Nobody),
	} {
		wantTitles(t, name, oneRoute("GET /old", rule, answer(404, "")), combined)
	}

	// A pattern without a method: the others are tried too.
	for method, want := range map[string][]string{"": nil, "PUT": {"a method without a rule is accepted"}} {
		s := oneRoute("/api/", access.Nobody, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != method {
				http.NotFound(w, r)
			}
		})
		delete(s.Rules, "/api/")
		s.Rules["GET /api/"] = access.Nobody
		s.Requests["GET /api/"] = Request{Params: Params{Tail: "x"}}
		r := check(s)
		if len(want) == 0 && !r.green() || len(want) > 0 && (r.count(broken) != 1 || !strings.Contains(r.String(), "GHX-RULE-02")) {
			t.Errorf("%s: got:\n%s", method, r)
		}
	}
	// Whoever may use one method is tried with the others, and not just the first actor.
	s = oneRoute("/api/", access.Nobody, func(w http.ResponseWriter, r *http.Request) {
		if who(r) != "root" || r.Method == "DELETE" {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, "top secret")
	})
	delete(s.Rules, "/api/")
	s.Rules["DELETE /api/"], s.Rules["GET /api/"] = access.Nobody, access.Roles("admin")
	below := Request{Params: Params{Tail: "x"}}
	s.Requests["GET /api/"], s.Requests["DELETE /api/"] = Request{Params: below.Params, Shows: "secret"}, below
	if r := check(s); !strings.Contains(r.String(), "GHX-RULE-02") {
		t.Errorf("only the first actor was tried:\n%s", r)
	}
}

// A page that is closed for everybody can be a defence.
func TestNobodyIsGuarded(t *testing.T) {
	Prove(t, func(_ *testing.T, off string) Spec {
		s := oneRoute("GET /old", access.Nobody, func(w http.ResponseWriter, r *http.Request) {
			if off == "" {
				http.NotFound(w, r)
				return
			}
			_, _ = io.WriteString(w, "top secret")
		})
		s.Requests["GET /old"] = Request{Shows: "secret"}
		return s
	}, "closed")
}

func TestMissingThatExists(t *testing.T) {
	const exists = "Missing of doc names an object that exists"
	page := func(kind string) func(id, text string) string {
		return map[string]func(id, text string) string{
			"json": func(id, text string) string {
				return fmt.Sprintf(`{"doc":{"id":%s,"text":%q,"tags":[],"next":null}}`, id, text)
			},
			"html":   func(_, text string) string { return "<p>" + text + "</p>" },
			"lines":  func(_, text string) string { return fmt.Sprintf(`{"lines":[%q]}`, text) },
			"scalar": func(_, text string) string { return fmt.Sprintf("%q", text) },
		}[kind]
	}
	for name, tt := range map[string]struct {
		kind   string
		exists string // whose document is in Missing
		none   string // the answer for a missing one with 200, or empty for 404
		want   []string
		unsure bool
	}{
		"missing":                   {"json", "", "", nil, false},
		"of anna":                   {"json", "anna", "", []string{exists}, false},
		"of ben":                    {"json", "ben", "", []string{exists}, false},
		"of nobody known":           {"json", "zoe", "", []string{exists}, false}, // the administrator sees it
		"HTML":                      {"html", "anna", "", nil, true},
		"HTML, no such page":        {"html", "", "<p>no such document</p>", nil, true},
		"JSON error":                {"json", "", `{"error":"no such document"}`, nil, true},
		"JSON null":                 {"json", "", `{"doc":null}`, nil, true},
		"JSON, zero":                {"json", "", `{"doc":{"id":0,"text":"","tags":[],"next":null}}`, nil, true},
		"JSON, one more":            {"json", "", `{"doc":{"id":0,"text":"x","tags":[],"next":null,"error":"none"}}`, nil, true},
		"JSON, other name":          {"json", "", `{"doc":{"id":0,"text":"x","error":[]}}`, nil, true},
		"JSON, other name for null": {"json", "", `{"doc":{"id":0,"text":"x","tags":[],"error":null}}`, nil, true},
		"JSON, empty list":          {"lines", "", `{"lines":[]}`, nil, true},
		"JSON, other type":          {"json", "", `{"doc":{"id":"none","text":"x","tags":[],"next":null}}`, nil, true},
		"JSON, no text":             {"json", "", `{"doc":{"id":0,"text":null,"tags":[],"next":null}}`, nil, true},
		"JSON that is only a text":  {"scalar", "", `"no such document"`, nil, true},
	} {
		a := newTiny()
		show := page(tt.kind)
		a.HandleFunc("GET /show/{n}", a.in(func(w http.ResponseWriter, r *http.Request) {
			for key, text := range a.docs {
				if owner, n, _ := strings.Cut(key, "/"); n == r.PathValue("n") && (owner == who(r) || who(r) == "root") {
					_, _ = io.WriteString(w, show(n, text))
					return
				}
			}
			if tt.none == "" {
				http.NotFound(w, r)
				return
			}
			_, _ = io.WriteString(w, tt.none)
		}))
		if tt.exists != "" {
			a.docs[tt.exists+"/777"] = "from the demo data"
		}
		s := a.spec()
		o := s.Objects["doc"]
		o.Read, o.Missing, o.Owners = "GET /show/{n}", Params{"n": "777"}, []string{"anna", "ben"}
		s.Objects["doc"] = o
		s.Routes = a.Routes()
		s.Rules["GET /show/{n}"] = access.AnyOf(access.Owner("doc"), access.Roles("admin"))
		r := check(s)
		got := slices.DeleteFunc(titlesOf(r), func(x string) bool { return x != exists })
		if !slices.Equal(got, tt.want) || tt.exists == "" && tt.none == "" && !r.green() {
			t.Errorf("%s: want %q, got:\n%s", name, tt.want, r)
		}
		if slices.Contains(r.missingUnsure, "doc") != tt.unsure {
			t.Errorf("%s: listed %v", name, r.missingUnsure)
		}
	}
}

// If Read does not show the fresh object either, it says nothing about Missing. The attacks
// report that.
func TestMissingWithABlindRead(t *testing.T) {
	a, s := editor("POST")
	a.HandleFunc("GET /blind/{n}", a.in(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `{"doc":"here"}`) }))
	o := s.Objects["doc"]
	o.Read = "GET /blind/{n}"
	s.Objects["doc"] = o
	s.Routes = a.Routes()
	s.Rules["GET /blind/{n}"] = access.Owner("doc")
	if r := check(s); r.green() || len(r.missingUnsure) > 0 {
		t.Errorf("listed %v, got:\n%s", r.missingUnsure, r)
	}
}

// Without a comparison, nobody needs Missing.
func TestMissingIsNotNeeded(t *testing.T) {
	a, s := editor("POST")
	a.docs["ben/777"] = "x"
	o := s.Objects["doc"]
	o.Missing = Params{"n": "777"}
	s.Objects["doc"] = o
	s.Rules["GET /docs/{n}"], s.Rules[editDoc] = access.Owner("doc").RevealsExistence(), access.Owner("doc").RevealsExistence()
	if r := wantTitles(t, "reveals", s); len(r.missingUnsure) > 0 {
		t.Errorf("listed: %v", r.missingUnsure)
	}
}

// A list says nothing about the object in Missing.
func TestMissingWithAListAsRead(t *testing.T) {
	s := lister(func(reader, key string) bool { return strings.HasPrefix(key, reader+"/") }, func(s string) string { return s })
	s.Routes = append(s.Routes, "GET /docs/{n}")
	o := s.Objects["doc"]
	o.Read = listDocs
	s.Objects["doc"] = o
	if r := check(s); len(r.missingUnsure) > 0 || strings.Contains(r.String(), "names an object that exists") {
		t.Errorf("got:\n%s", r)
	}
}

// Two mutations that a review found: a write that repeats the own text is no proof, and a
// key that is bound to another kind is none of the object of the rule.
func TestWhatNamesTheObject(t *testing.T) {
	const title = "the request names no doc"
	a, s := editor("POST")
	const touch = "POST /touch"
	a.HandleFunc(touch, a.in(func(w http.ResponseWriter, r *http.Request) {
		for _, key := range sortedKeys(a.docs) {
			if strings.HasPrefix(key, who(r)+"/") {
				_, _ = io.WriteString(w, a.docs[key])
			}
		}
		_, _ = io.WriteString(w, "touched")
	}))
	s.Routes, s.Rules[touch], s.Requests[touch] = append(s.Routes, touch), access.Owner("doc"), Request{Shows: "touched"}
	if r := check(s); !slices.Contains(titlesOf(r), title) {
		t.Errorf("the answer to a write counts:\n%s", r)
	}

	a, s = editor("POST")
	const stamp = "POST /stamp/{n}"
	a.HandleFunc(stamp, a.in(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "stamped") }))
	s.Objects["folder"] = Object{New: s.Objects["doc"].New}
	s.Routes, s.Rules[stamp], s.Requests[stamp] = append(s.Routes, stamp), access.Owner("doc").Param("n", "folder", "n"), Request{Shows: "stamped"}
	if r := check(s); !slices.Contains(titlesOf(r), title) {
		t.Errorf("the key of a folder names a document:\n%s", r)
	}
}
