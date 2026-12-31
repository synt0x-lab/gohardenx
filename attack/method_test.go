package attack

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
)

// Requests that name another method, and HEAD.

const spaceDoc = "/spaces/{space}/docs/{n}"

// overriding is an application that lets a request name another method. A check in front of
// the routes looks at the method before that, unless early is set.
type overriding struct {
	names  func(r *http.Request) string
	from   string // the methods that such a request may have, separated by spaces
	early  bool
	route  string                   // the method of the route; PUT if empty
	body   Body                     // JSON if empty
	login  string                   // see withLogin
	origin bool                     // the check is about the origin; the handler itself looks at the owner
	open   bool                     // no check at all
	inside func(origin string) bool // a check of the origin for whatever writes, also if it is only named
	every  bool                     // the check is about every write, and not only the method of the route
	trace  *Trace
}

func inHeader(name string) func(*http.Request) string {
	return func(r *http.Request) string { return r.Header.Get(name) }
}

func inQuery(r *http.Request) string { return r.URL.Query().Get("_method") }

// inForm is like PostFormValue: the query does not count.
func inForm(r *http.Request) string {
	if r.Method != http.MethodPost || r.Header.Get("Content-Type") != formType {
		return ""
	}
	b, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(strings.NewReader(string(b)))
	v, _ := url.ParseQuery(string(b))
	return v.Get("_method")
}

func (o overriding) spec() Spec {
	a := newTiny()
	if o.route == "" {
		o.route = http.MethodPut
	}
	owns := func(r *http.Request) bool {
		parts := strings.Split(r.URL.Path, "/")
		return len(parts) < 3 || parts[1] != "spaces" || who(r) == parts[2]
	}
	doc := func(ask bool, h func(w http.ResponseWriter, r *http.Request, key string)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			key := r.PathValue("space") + "/" + r.PathValue("n")
			if _, ok := a.docs[key]; !ok || ask && !owns(r) {
				http.NotFound(w, r)
				return
			}
			h(w, r, key)
		}
	}
	a.HandleFunc("GET "+spaceDoc, doc(true, func(w http.ResponseWriter, _ *http.Request, key string) { _, _ = io.WriteString(w, a.docs[key]) }))
	a.HandleFunc(o.route+" "+spaceDoc, doc(o.origin, func(w http.ResponseWriter, r *http.Request, key string) {
		if r.Method == http.MethodDelete {
			delete(a.docs, key)
			return
		}
		var in struct{ Text string }
		b, _ := io.ReadAll(r.Body)
		if json.Unmarshal(b, &in) != nil {
			v, _ := url.ParseQuery(string(b) + "&" + r.URL.RawQuery)
			if in.Text = v.Get("text"); in.Text == "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		}
		a.docs[key] = in.Text
	}))
	rename := func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if slices.Contains(strings.Fields(o.from), r.Method) {
				if name := o.names(r); name != "" {
					o.trace.Ran("override")
					if r.Method == http.MethodGet && r.Header.Get("Content-Type") == formType {
						r.Body = http.NoBody // ParseForm does not read it either
					}
					r.Method = name
				}
			}
			h.ServeHTTP(w, r)
		})
	}
	checked := func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ok := owns(r)
			if o.origin {
				ok = r.Header.Get("Origin") == "http://localhost"
			}
			if !ok && !o.open && (r.Method == o.route || o.every && r.Method != http.MethodGet) {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			h.ServeHTTP(w, r)
		})
	}
	inside := func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if o.inside != nil && r.Method != http.MethodGet && !o.inside(r.Header.Get("Origin")) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			h.ServeHTTP(w, r)
		})
	}
	h := checked(rename(inside(a)))
	if o.early {
		h = rename(checked(a))
	}
	s := a.spec()
	s.Actors = s.Actors[:2]
	s.Target = Handler(h)
	s.Routes = a.Routes()
	s.Rules["GET "+spaceDoc], s.Rules[o.route+" "+spaceDoc] = access.Owner("doc"), access.Owner("doc")
	if o.body.Data == "" && o.route != http.MethodDelete {
		o.body = JSON(map[string]string{"text": Marker})
	}
	s.Requests[o.route+" "+spaceDoc] = Request{Body: o.body}
	obj := s.Objects["doc"]
	obj.Read = "GET " + spaceDoc
	s.Objects["doc"] = obj
	s.Trace = o.trace
	if o.login != "" {
		s = withLogin(s, h, o.login)
	}
	return s
}

func textForm() Body { return Form(url.Values{"text": {Marker}}) }

func TestOtherMethod(t *testing.T) {
	const usual = "X-HTTP-Method-Override"
	for name, tt := range map[string]struct {
		app  overriding
		text string // in the finding, or empty if there is none
	}{
		usual:                    {overriding{names: inHeader(usual), from: "POST"}, "after a POST request that names PUT, and not after"},
		"X-HTTP-Method":          {overriding{names: inHeader("X-HTTP-Method"), from: "POST"}, "after a POST request that names PUT, and not after"},
		"X-Method-Override":      {overriding{names: inHeader("X-Method-Override"), from: "POST"}, "after a POST request that names PUT, and not after"},
		"in the query":           {overriding{names: inQuery, from: "POST"}, "X-Method-Override and _method (credentials"},
		"in a form":              {overriding{names: inForm, from: "POST", body: textForm()}, "with _method=PUT in the form (credentials"},
		"in a form, no body":     {overriding{names: inForm, from: "POST", route: "DELETE"}, "with _method=DELETE in the form (credentials"},
		"delete":                 {overriding{names: inHeader(usual), from: "POST", route: "DELETE"}, "after a POST request that names DELETE"},
		"with GET":               {overriding{names: inHeader(usual), from: "GET"}, "after a GET request that names PUT"},
		"with GET, for POST":     {overriding{names: inQuery, from: "GET", route: "POST"}, "after a GET request that names POST"},
		"with GET, a form":       {overriding{names: inQuery, from: "GET", body: textForm()}, "after a GET request that names PUT"},
		"with GET, own origin":   {overriding{names: inQuery, from: "GET", route: "DELETE", inside: func(origin string) bool { return origin == "http://localhost" }}, "after a GET request that names DELETE"},
		"other site, no origin":  {overriding{names: inQuery, from: "GET", route: "DELETE", login: "cookie", origin: true, inside: func(origin string) bool { return origin == "" || origin == "http://localhost" }}, "after a GET request that names DELETE"},
		"other site":             {overriding{names: inForm, from: "POST", body: textForm(), login: "cookie", origin: true}, "with _method=PUT in the form and in its address (credentials omitted), from another website"},
		"other site, no body":    {overriding{names: inForm, from: "POST", route: "DELETE", login: "cookie", origin: true}, "A form on another website can send it"},
		"other site, JSON":       {overriding{names: inQuery, from: "POST", login: "cookie", origin: true}, "with _method=PUT in the address (credentials omitted), from another website"},
		"other site, GET":        {overriding{names: inQuery, from: "GET", route: "POST", body: textForm(), login: "cookie", origin: true}, "with _method=POST in the address (credentials omitted), from another website"},
		"other site, GET, basic": {overriding{names: inQuery, from: "GET", route: "DELETE", login: "basic", origin: true}, "after a GET request that names DELETE"},
		// Safe, although it may look otherwise.
		"no such names":            {overriding{}, ""},
		"before the check":         {overriding{names: inHeader(usual), from: "GET POST", early: true}, ""},
		"before the check, form":   {overriding{names: inForm, from: "POST", body: textForm(), early: true, login: "cookie", origin: true}, ""},
		"every method is checked":  {overriding{names: inQuery, from: "POST", login: "cookie", origin: true, every: true}, ""},
		"a login that is not sent": {overriding{names: inQuery, from: "GET POST", login: "bearer", origin: true}, ""},
	} {
		s := tt.app.spec()
		r := check(s)
		route := s.Routes[len(s.Routes)-1]
		if tt.text == "" {
			if !r.green() || r.heldOn[route] == 0 {
				t.Errorf("%s: want green, got:\n%s", name, r)
			}
			continue
		}
		if idsOf(r) != otherMethod || r.count(broken) != 1 || !strings.Contains(r.String(), tt.text) {
			t.Errorf("%s: want one finding with %q, got:\n%s", name, tt.text, r)
		}
	}
}

// The policy looks at the method before the name counts. It is the same for all writes, and
// only some of those who may not write get past it with another method.
func TestOtherMethodOfEverybodyRefused(t *testing.T) {
	put := "PUT " + spaceDoc
	build := func(first, second string) (Spec, map[string]bool) {
		asked := map[string]bool{}
		o := overriding{names: inHeader("X-HTTP-Method-Override"), from: "POST", open: true}
		s := o.spec()
		do := s.Target.do
		s.Target.do = func(r *http.Request) exchange {
			own := strings.HasPrefix(r.URL.Path, "/spaces/"+who(r)+"/")
			if !namesNothing(r) || r.Method == http.MethodHead {
				asked[r.Method+" "+who(r)] = true
			}
			if strings.HasPrefix(r.URL.Path, "/spaces/") && !own && r.Method != http.MethodHead && (r.Method != http.MethodPost || who(r) != "ben") {
				return exchange{status: http.StatusNotFound, header: http.Header{}}
			}
			return do(r)
		}
		roles := map[string]string{"anna": "user", "ben": "support"}
		all := map[string]Actor{}
		for _, a := range newTiny().spec().Actors {
			all[a.Name] = a
		}
		s.Actors = nil
		for _, n := range []string{first, second} {
			a := all[n]
			a.Role = roles[n]
			s.Actors = append(s.Actors, a)
		}
		return s, asked
	}
	for _, order := range [][2]string{{"anna", "ben"}, {"ben", "anna"}} {
		s, asked := build(order[0], order[1])
		r := check(s)
		if idsOf(r) != otherMethod || !strings.Contains(r.String(), "  "+put+": a request that names another method") || !strings.Contains(r.String(), "actors:   ben\n") {
			t.Errorf("%v: got:\n%s", order, r)
		}
		if !asked["POST anna"] || !asked["HEAD anna"] || !asked["HEAD ben"] {
			t.Errorf("%v: asked %v", order, asked)
		}
	}
}

// A login that may only read is refused at its own object because of the method. The check of
// the owner lets it in there, so only the own object shows the fault.
func TestOtherMethodOnOwnObject(t *testing.T) {
	for _, early := range []bool{false, true} {
		for _, first := range []bool{false, true} {
			s := overriding{names: inHeader("X-HTTP-Method-Override"), from: "GET POST", early: true}.spec()
			do := s.Target.do
			s.Target.do = func(r *http.Request) exchange {
				method := r.Method
				if name := r.Header.Get("X-HTTP-Method-Override"); early && name != "" {
					method = name
				}
				if r.Header.Get("X-Only-Reads") != "" && method != http.MethodGet && method != http.MethodHead {
					return exchange{status: http.StatusForbidden, header: http.Header{}}
				}
				return do(r)
			}
			token := s.Actors[0]
			token.Name, token.User, token.Role = "anna-read", "anna", "read token"
			login := token.Login
			token.Login = func() (Auth, error) {
				auth, err := login()
				return func(r *http.Request) error { r.Header.Set("X-Only-Reads", "1"); return auth(r) }, err
			}
			if s.Actors = append(s.Actors, token); first {
				s.Actors = []Actor{token, s.Actors[0], s.Actors[1]}
			}
			put := "PUT " + spaceDoc
			s.Rules[put] = access.Owner("doc").WithRole(s.Actors[1].Role)
			r := check(s)
			if early && !r.green() || !early && (idsOf(r) != otherMethod || !strings.Contains(r.String(), "actors:   anna-read\n") || !strings.Contains(r.String(), "after a GET request")) {
				t.Errorf("early %v, first %v: got:\n%s", early, first, r)
			}
		}
	}
}

// A form on another site that uses GET has everything in the address, and a browser sends no
// Origin with it.
func TestFormWithGet(t *testing.T) {
	s := overriding{login: "cookie", body: textForm()}.spec()
	do, forms := s.Target.do, 0
	s.Target.do = func(r *http.Request) exchange {
		if r.Method == http.MethodGet && inQuery(r) != "" && r.Header.Get("Sec-Fetch-Site") == "cross-site" {
			forms++
			if b, _ := io.ReadAll(r.Body); len(b) > 0 || r.Header.Get("Content-Type") != "" || r.Header.Get("Origin") != "" || len(r.URL.Query().Get("text")) < 10 {
				t.Errorf("a browser does not send this: %s %v with %d bytes", r.URL.Path, r.Header, len(b))
			}
		}
		return do(r)
	}
	if r := check(s); !r.green() || forms != 1 {
		t.Errorf("%d forms, got:\n%s", forms, r)
	}
}

// What the names prove nothing about is listed, and never held.
func TestOtherMethodNotTried(t *testing.T) {
	put, named := "PUT "+spaceDoc, overriding{names: inHeader("X-HTTP-Method-Override"), from: "GET POST"}
	early := named
	early.early = true
	addRoute := func(o overriding, pattern string, h http.HandlerFunc, edit func(s *Spec)) Spec {
		s := o.spec()
		do, m := s.Target.do, http.NewServeMux()
		m.HandleFunc(pattern, h)
		at, _ := parsePattern(pattern)
		s.Target.do = func(r *http.Request) exchange {
			if r.Method == at.method && namesNothing(r) {
				return Handler(m).do(r)
			}
			return do(r)
		}
		s.Routes = append(slices.Clone(s.Routes), pattern)
		edit(&s)
		return s
	}
	var posted int
	post := func(http.ResponseWriter, *http.Request) { posted++ }

	// There is no object, or an allowed write shows nothing in its Read.
	a, s := editor("PUT")
	s.Target = Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if key := who(r) + strings.TrimPrefix(r.URL.Path, "/docs"); r.Method == http.MethodPut && a.docs[key] != "" {
			_, _ = io.WriteString(w, "saved") // which is not true
			return
		}
		a.ServeHTTP(w, r)
	}))
	s.Requests[putNote] = Request{Body: textForm(), Shows: "saved"}
	if r := check(s); !slices.Equal(r.methodUnseen, []string{putNote}) || !r.green() {
		t.Errorf("no change: listed %v:\n%s", r.methodUnseen, r)
	}
	if r := check(oneRoute("POST /do", access.SignedIn, newTiny().in(post))); !slices.Equal(r.methodUnseen, []string{"POST /do"}) || !strings.Contains(r.String(), "no allowed write shows a change through Object.Read:\n  POST /do\n") {
		t.Errorf("no object: listed %v", r.methodUnseen)
	}
	// Nobody else gets a request at a route that is left out or has no rule.
	left := []LeftOut{{Routes: []string{"POST " + spaceDoc}, Reason: "tested elsewhere"}}
	for name, edit := range map[string]func(*Spec){"left out": func(s *Spec) { s.LeftOut = left }, "no rule": func(*Spec) {}} {
		posted = 0
		r := check(addRoute(early, "POST "+spaceDoc, post, edit))
		if posted > 0 || !slices.Equal(r.methodUntried, []string{put}) || r.heldOn[put] != check(early.spec()).heldOn[put]-1 {
			t.Errorf("%s: %d requests, listed %v:\n%s", name, posted, r.methodUntried, r)
		}
	}
	// The same with a route that has another pattern, but answers the address too.
	for _, left := range []string{"POST /spaces/{a}/docs/{b}", "POST /spaces/{rest...}", "/spaces/{a}/docs/{b}", "/spaces/", "POST /{a}/{b}/{c}/{d}", "HEAD /{a}/{b}/{c}/{d}"} {
		s, sent := early.spec(), 0
		do := s.Target.do
		method, _, one := strings.Cut(left, " ")
		s.Target.do = func(r *http.Request) exchange {
			if strings.HasPrefix(r.URL.Path, "/spaces/") && (one && r.Method == method || !one && r.Method != http.MethodGet && r.Method != http.MethodPut) {
				sent++
			}
			return do(r)
		}
		s.Routes = append(slices.Clone(s.Routes), left)
		s.LeftOut = []LeftOut{{Routes: []string{left}, Reason: "sends mail"}}
		if r := check(s); !r.green() || sent > 0 || (method != http.MethodHead) != slices.Equal(r.methodUntried, []string{put}) {
			t.Errorf("%s: %d requests, listed %v:\n%s", left, sent, r.methodUntried, r)
		}
	}
	// A fallback that is left out does not serve the address of another route.
	r := check(addRoute(early, "POST "+spaceDoc, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }, func(s *Spec) {
		s.Rules["POST "+spaceDoc] = access.Nobody
		s.Requests["POST "+spaceDoc] = Request{Params: Params{"space": "anna", "n": "0"}}
		s.Routes = append(s.Routes, "GET / (fallback)")
		s.LeftOut = []LeftOut{{Routes: []string{"GET / (fallback)"}, Reason: "the front end"}}
	}))
	if !r.green() || len(r.methodUntried) > 0 {
		t.Errorf("fallback: listed %v:\n%s", r.methodUntried, r)
	}
	// The plain POST changes the object too.
	a, s = editor("PUT")
	key := func(r *http.Request) string {
		for k := range a.docs {
			if strings.HasSuffix(k, "/"+strings.TrimPrefix(r.URL.Path, "/docs/")) {
				return k
			}
		}
		return ""
	}
	do := s.Target.do
	s.Target.do = func(r *http.Request) exchange {
		if r.Method == http.MethodPost {
			a.docs[key(r)] += "a comment "
			return exchange{status: 204, header: http.Header{}}
		}
		return do(r)
	}
	if r := check(s); len(r.brokenBy()) > 0 || !slices.Equal(r.methodPlain, []string{putNote + ": POST as anna", putNote + ": POST as ben", putNote + ": POST as anonymous"}) || !strings.Contains(r.String(), "add it with a rule:\n  "+putNote+": POST as anna\n") {
		t.Errorf("plain POST: listed %v:\n%s", r.methodPlain, r)
	}
	// The same from another website, as somebody who may use the route.
	s = overriding{login: "cookie", origin: true}.spec()
	do = s.Target.do
	s.Target.do = func(r *http.Request) exchange {
		if r.Method == http.MethodPost && r.Header.Get("Origin") == crossSite {
			r.Method = http.MethodPut
			r.Header.Set("Origin", "http://localhost")
		}
		return do(r)
	}
	if r := check(s); !r.green() || !slices.Equal(r.methodPlain, []string{put + ": POST as anna, from another website"}) {
		t.Errorf("plain POST from another site: listed %v:\n%s", r.methodPlain, r)
	}
	// An error is not a refusal, also not that of the comparison.
	for name, fails := range map[string]func(r *http.Request) bool{
		"named": func(r *http.Request) bool { return !namesNothing(r) },
		"plain": func(r *http.Request) bool { return r.Method == http.MethodPost && namesNothing(r) },
	} {
		o := named
		if o.from = "POST"; name == "named" {
			o = early
		}
		s := o.spec()
		do := s.Target.do
		s.Target.do = func(r *http.Request) exchange {
			if fails(r) {
				return exchange{status: http.StatusTooManyRequests, header: http.Header{}}
			}
			return do(r)
		}
		if r := check(s); idsOf(r) != "?" || !strings.Contains(r.String(), "a request that names another method, or the same one without that name, ended in an error") {
			t.Errorf("%s: want one that cannot be judged, got:\n%s", name, r)
		}
	}
}

// namesNothing reports whether a request names no other method.
func namesNothing(r *http.Request) bool { return !namesMethod(r) && inQuery(r) == "" }

// Somebody who gets in anyway needs no other method.
func TestOtherMethodOnlyIfRefused(t *testing.T) {
	r := check(docsSpec(newTiny().withDocs(false)))
	if idsOf(r) != foreignObject {
		t.Errorf("an open route: got:\n%s", r)
	}
	o := overriding{names: inHeader("X-HTTP-Method-Override"), from: "POST", open: true}
	if r := check(o.spec()); idsOf(r) != visitorGetsIn+" "+foreignObject {
		t.Errorf("an open route with names: got:\n%s", r)
	}
	// Whatever a visitor may do needs no other method either. The report has a list for these.
	r = check(oneRoute("PUT /do", access.Public, func(http.ResponseWriter, *http.Request) {}))
	if len(r.methodUnseen) > 0 || !strings.Contains(r.String(), "PUT /do") {
		t.Errorf("a public route: got:\n%s", r)
	}
}

// If the token of an actor may belong to a visitor, a refusal may come from the defence against
// CSRF. Then nothing held.
func TestOtherMethodWithForeignToken(t *testing.T) {
	put := "PUT " + spaceDoc
	held := func(strange, left bool) int {
		s := overriding{names: inHeader("X-HTTP-Method-Override"), from: "POST", early: true}.spec()
		do := s.Target.do
		s.Target.do = func(r *http.Request) exchange {
			if r.URL.Path == "/token" {
				page := `<input name="csrf" value="abcdefgh">`
				if who(r) == "ben" || who(r) != "" && !strange {
					page = "a page for users" + page
				}
				return exchange{status: http.StatusOK, header: http.Header{}, body: page}
			}
			return do(r)
		}
		s.Requests[put] = Request{Body: s.Requests[put].Body, Token: Token{From: "GET /token", Field: "csrf", Header: "X-CSRF"}}
		s.Routes, s.Rules["GET /token"] = append(slices.Clone(s.Routes), "GET /token"), access.Public
		if left {
			s.Routes = append(s.Routes, "POST "+spaceDoc)
			s.LeftOut = []LeftOut{{Routes: []string{"POST " + spaceDoc}, Reason: "a test"}}
		}
		r := check(s)
		if strings.Contains(r.String(), "the CSRF token of anna may belong to a visitor") != strange || len(r.methodUntried) > 0 != left {
			t.Errorf("got:\n%s", r)
		}
		return r.heldOn[put]
	}
	if with, without := held(false, false), held(false, true); with != without+1 {
		t.Errorf("own tokens: %d held, and %d if nothing is tried", with, without)
	}
	if with, without := held(true, false), held(true, true); with != without {
		t.Errorf("the token of a visitor: %d held, and %d if nothing is tried", with, without)
	}
}

// The Spec itself may name the method, in any case. The comparison does not.
func TestOtherMethodNamedByTheSpec(t *testing.T) {
	put := "PUT " + spaceDoc
	form := func(more string) Body { b := textForm(); b.Data = more + "&" + b.Data; return b }
	for name, tt := range map[string]struct {
		names func(*http.Request) string
		q     Request
	}{
		"header":       {inHeader("X-HTTP-Method-Override"), Request{Body: textForm(), Header: map[string]string{"x-http-method-override": "PUT", "X-Other": "kept"}}},
		"other header": {inHeader("X-Method-Override"), Request{Body: textForm(), Header: map[string]string{"X-METHOD-OVERRIDE": "PUT", "X-Other": "kept"}}},
		"query":        {inQuery, Request{Body: textForm(), Query: map[string]string{"_method": "PUT", "other": "kept"}}},
		"form":         {inForm, Request{Body: form("_method=PUT&other=kept")}},
	} {
		for range 10 { // the order of a map must not decide
			s := overriding{names: tt.names, from: "POST", body: textForm()}.spec()
			do, lost := s.Target.do, 0
			s.Target.do = func(r *http.Request) exchange {
				if r.Method != http.MethodGet && r.Method != http.MethodHead && strings.HasPrefix(r.URL.Path, "/spaces/") {
					b, _ := io.ReadAll(r.Body)
					r.Body = io.NopCloser(strings.NewReader(string(b)))
					if r.Header.Get("X-Other")+r.URL.Query().Get("other") != "kept" && !strings.Contains(string(b), "other=kept") {
						lost++
					}
				}
				return do(r)
			}
			s.Requests[put] = tt.q
			if r := check(s); idsOf(r) != otherMethod || len(r.methodPlain) > 0 || lost > 0 {
				t.Fatalf("%s: %d requests lost the rest, listed %v, got:\n%s", name, lost, r.methodPlain, r)
			}
			if len(tt.q.Header)+len(tt.q.Query) == 1 {
				t.Fatalf("%s: the Spec was changed", name)
			}
		}
	}
}

// A counter of views is no write by a named method.
func TestOtherMethodAndViews(t *testing.T) {
	for _, counts := range []bool{true, false} {
		a, s := editor("PUT")
		views := map[string]int{}
		s = withLogin(s, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			key := who(r) + strings.TrimPrefix(r.URL.Path, "/docs")
			if a.docs[key] != "" && r.Method == http.MethodGet {
				views[key]++
			}
			if of, ok := strings.CutPrefix(r.URL.Path, "/stats"); ok { // which does not count
				_, _ = fmt.Fprintf(w, "%s %d views", a.docs[who(r)+of], views[who(r)+of])
				return
			}
			a.ServeHTTP(w, r)
		}), "cookie")
		o := s.Objects["doc"]
		o.Read = "GET /stats/{n}"
		s.Objects["doc"] = o
		s.Requests[readIt] = Request{CountsViews: counts}
		if r := check(s); len(r.brokenBy()) > 0 || r.green() != counts || (len(r.methodPlain) > 0) == counts {
			t.Errorf("CountsViews %v: got:\n%s", counts, r)
		}
	}
}

// The refused actor has a CSRF token of their own, so that the defence against CSRF does not
// hide the missing check. A form on another site has none.
func TestOtherMethodAndTokens(t *testing.T) {
	put := "PUT " + spaceDoc
	for _, header := range []string{"", "X-CSRF"} {
		foreign, tokens := 0, map[string]string{}
		s := overriding{names: inHeader("X-HTTP-Method-Override"), from: "POST", login: "cookie", body: textForm()}.spec()
		do := s.Target.do
		answer := func(status int, body string) exchange {
			return exchange{status: status, header: http.Header{}, body: body}
		}
		s.Target.do = func(r *http.Request) exchange {
			name := ""
			if c, err := r.Cookie("session"); err == nil {
				name = knownUser(c.Value)
			}
			if r.URL.Path == "/token" {
				if name == "" {
					return answer(http.StatusUnauthorized, "")
				}
				tokens[name] = newMarker()
				return answer(http.StatusOK, `<input name="csrf" value="`+tokens[name]+`">`)
			}
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				b, _ := io.ReadAll(r.Body)
				r.Body = io.NopCloser(strings.NewReader(string(b)))
				v, _ := url.ParseQuery(string(b))
				token := v.Get("csrf") + r.Header.Get("X-CSRF")
				if strings.Contains(r.Header.Get("Origin"), "attacker") && token != "" {
					foreign++
				}
				if token == "" || token != tokens[name] {
					return answer(http.StatusForbidden, "")
				}
			}
			return do(r)
		}
		s.Requests[put] = Request{Body: textForm(), Token: Token{From: "GET /token", Field: "csrf", Header: header, FromFor: map[string]string{Anonymous: ""}}}
		s.Routes, s.Rules["GET /token"] = append(slices.Clone(s.Routes), "GET /token"), access.SignedIn
		r := check(s)
		if idsOf(r) != otherMethod || !strings.Contains(r.String(), "actors:   anna") || strings.Contains(r.String(), "from another website") || foreign > 0 {
			t.Errorf("header %q: %d requests of another site have a token:\n%s", header, foreign, r)
		}
	}
}

func TestHead(t *testing.T) {
	get := "GET /page"
	app := func(head func(w http.ResponseWriter, r *http.Request)) Spec {
		a := newTiny()
		s := a.spec()
		s.Routes, s.Rules[get] = []string{"GET /me", get}, access.Roles("admin")
		s.Target = Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path != "/page":
				a.ServeHTTP(w, r)
			case r.Method == http.MethodHead:
				head(w, r)
			case who(r) != "root":
				w.WriteHeader(http.StatusForbidden)
			}
		}))
		return s
	}
	r := check(app(func(http.ResponseWriter, *http.Request) {}))
	if !r.green() || !slices.Equal(r.headAnswered, []string{get + " as anna", get + " as ben", get + " as anonymous"}) || !strings.Contains(r.String(), "GET is refused, and HEAD is answered without an error.") {
		t.Errorf("answered: listed %v:\n%s", r.headAnswered, r)
	}
	for _, status := range []int{303, 403, 405} {
		if r := check(app(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) })); !r.green() || len(r.headAnswered) > 0 {
			t.Errorf("%d: listed %v:\n%s", status, r.headAnswered, r)
		}
	}
	wantOnly(t, app(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }), inconclusive, "HEAD, where GET is refused, ended in an error")
	// Not where HEAD is a route of its own that is left out.
	s, sent := app(func(http.ResponseWriter, *http.Request) {}), 0
	do := s.Target.do
	s.Target.do = func(r *http.Request) exchange {
		if r.Method == http.MethodHead {
			sent++
		}
		return do(r)
	}
	s.Routes = append(s.Routes, "HEAD /page")
	s.LeftOut = []LeftOut{{Routes: []string{"HEAD /page"}, Reason: "tested elsewhere"}}
	if r := check(s); !r.green() || sent > 2 || len(r.headAnswered) > 0 { // two for GET /me
		t.Errorf("left out: %d requests, listed %v:\n%s", sent, r.headAnswered, r)
	}
}
