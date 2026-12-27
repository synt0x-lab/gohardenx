package attack

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/gohardenx/access"
)

// What the attacks with another method, an extra field and a very large body have in common.

// The answers to these requests are no ordinary ones, so the older checks do not see them.
func TestOtherNewRequestsAreNotObserved(t *testing.T) {
	strange := func(r *http.Request) bool {
		return r.Method == http.MethodHead || r.ContentLength < 0 || r.ContentLength > mib || r.Method == http.MethodPost || inQuery(r) != ""
	}
	a := newTiny().withDocs(true)
	s := docsSpec(a)
	put := s.Requests[writeDoc]
	put.MaxBody = mib
	s.Requests[writeDoc], s.Routes = put, a.Routes()
	delete(s.SkipChecks, Headers)
	delete(s.SkipChecks, Cookies)
	n := 0
	s.Target = Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strange(r) {
			n++
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "x"})
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusMethodNotAllowed)
			_, _ = w.Write([]byte("<p>no</p>"))
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		a.ServeHTTP(w, r)
	}))
	if r := check(s); !r.green() || n == 0 {
		t.Errorf("%d requests, got:\n%s", n, r)
	}
}

// Each is accepted by an exception, and by a baseline that knows it.
func TestLimitsAccepted(t *testing.T) {
	builds := map[string]func() Spec{
		otherMethod:   func() Spec { return overriding{names: inHeader("X-HTTP-Method-Override"), from: "POST"}.spec() },
		extraField:    func() Spec { return profile{take: everyField}.spec() },
		unlimitedBody: func() Spec { return taking(JSON(record{"a": 1}), readJSON(0)) },
	}
	routes := map[string]string{otherMethod: "PUT " + spaceDoc, extraField: patchMe, unlimitedBody: putBig}
	for id, build := range builds {
		s := build()
		actors := []string{"anna"}
		if id == otherMethod {
			actors = append(actors, "ben", Anonymous)
		}
		s.Exceptions = []Exception{{Route: routes[id], Finding: id, Actors: actors, Evidence: evidenceOf(check(build()), id), Reason: "a test", Until: "2999-01-01"}}
		if r := check(s); !r.green() || len(r.accepted) != 1 {
			t.Errorf("%s: want one accepted, got:\n%s", id, r)
		}
		s = build()
		s.Routes = slices.Clone(s.Routes)
		if s.Routes = slices.DeleteFunc(s.Routes, func(p string) bool { return p == routes[id] }); len(s.Routes) == 0 {
			t.Fatal("no routes are left")
		}
		delete(s.Rules, routes[id])
		delete(s.Requests, routes[id])
		s.Routes, s.LeftOut = append(s.Routes, routes[id]), []LeftOut{{Routes: []string{routes[id]}, Reason: "a test"}}
		if r := check(s); !r.green() {
			t.Errorf("%s: a route that is left out was attacked:\n%s", id, r)
		}
	}
}

// Without the defence, the attacks notice it, and the code in its place must be reached by
// their own requests.
func init() {
	methods := func(login string, origin bool) func(*testing.T, string) Spec {
		return func(_ *testing.T, off string) Spec {
			o := overriding{names: inForm, from: "POST", body: textForm(), login: login, origin: origin, early: off == ""}
			if off != "" {
				o.trace = &Trace{}
			}
			return o.spec()
		}
	}
	fields := func(_ *testing.T, off string) Spec {
		o := profile{take: onlyName}
		if off != "" {
			o.trace = &Trace{}
			o.take = func(rec, in record) int {
				switch {
				case off == "fields":
					o.trace.Ran(off)
				case in["admin"] != nil:
					o.trace.Ran("late") // reached by nothing else, and nothing is stored
					return onlyName(rec, in)
				default:
					o.trace.Ran("ordinary")
				}
				return everyField(rec, in)
			}
			if off == "late" {
				take := o.take
				o.take = func(rec, in record) int {
					if in["admin"] == nil {
						return onlyName(rec, in)
					}
					return take(rec, in)
				}
			}
		}
		return o.spec()
	}
	limit := func(_ *testing.T, off string) Spec {
		tr := &Trace{}
		large := func(r *http.Request) bool { return r.ContentLength < 0 || r.ContentLength > mib }
		s := taking(JSON(record{"a": 1}), func(w http.ResponseWriter, r *http.Request) {
			switch {
			case off == "limit":
				tr.Ran(off)
				readJSON(0)(w, r)
				return
			case off == "late" && large(r):
				tr.Ran(off)
			}
			readJSON(mib)(w, r)
		})
		s.Trace = tr
		return s
	}
	put := "PUT " + spaceDoc
	prove := func(build func(*testing.T, string) Spec, off, route, runs string) func(*testing.T) {
		return func(t *testing.T) {
			ProveRoutes(t, build, withReasons(t, build, Proof{Defence: off, Routes: []string{route}, Runs: []string{runs}})...)
		}
	}
	forgedOnly := func(_ *testing.T, off string) Spec {
		s := overriding{login: "cookie"}.spec()
		tr, do := &Trace{}, s.Target.do
		s.Trace = tr
		s.Target.do = func(r *http.Request) exchange {
			if off != "" && inQuery(r) != "" && r.Header.Get("Origin") == crossSite {
				tr.Ran(off)
			}
			return do(r)
		}
		return s
	}
	for name, c := range map[string]struct {
		run   func(t *testing.T)
		green bool
		want  []string
		not   []string
	}{
		"another method":                   {prove(methods("", false), "order", put, "override"), true, []string{"\nGUARDED  order:", otherMethod + "  " + put}, []string{"UNPROVEN"}},
		"another method, other site":       {prove(methods("cookie", true), "order", put, "override"), true, []string{"\nGUARDED  order:", otherMethod + "  " + put}, []string{"UNPROVEN"}},
		"another method, Prove":            {func(t *testing.T) { Prove(t, methods("", false), "order") }, true, []string{"\nGUARDED  order:"}, nil},
		"another method, ran only forged":  {prove(forgedOnly, "late", put, "late"), false, []string{"UNPROVEN  late: no attack reached the code in its place (late)"}, []string{"UNGUARDED", "\nGUARDED"}},
		"extra field":                      {prove(fields, "fields", patchMe, "fields"), true, []string{"\nGUARDED  fields:", extraField + "  " + patchMe}, []string{"UNPROVEN"}},
		"extra field, Prove":               {func(t *testing.T) { Prove(t, fields, "fields") }, true, []string{"\nGUARDED  fields:", extraField}, nil},
		"extra field, ran only for Extra":  {prove(fields, "late", patchMe, "late"), false, []string{"UNPROVEN  late: no attack reached the code in its place (late)"}, []string{"UNGUARDED", "\nGUARDED"}},
		"extra field, other code":          {prove(fields, "fields", patchMe, "ordinary"), false, []string{"UNPROVEN  fields: an attack succeeds without it, but did not reach the code in its place (ordinary)"}, []string{"\nGUARDED"}},
		"very large body":                  {prove(limit, "limit", putBig, "limit"), true, []string{"\nGUARDED  limit:", unlimitedBody + "  " + putBig}, []string{"UNPROVEN"}},
		"very large body, Prove":           {func(t *testing.T) { Prove(t, limit, "limit") }, true, []string{"\nGUARDED  limit:", unlimitedBody}, nil},
		"very large body, ran only for it": {prove(limit, "late", putBig, "late"), false, []string{"UNPROVEN  late: no attack reached the code in its place (late)"}, []string{"UNGUARDED", "\nGUARDED"}},
	} {
		proofCases[name] = c
	}
}

// Nothing from the application or from Value gets into the report.
func TestLimitsPrintNoValues(t *testing.T) {
	const secret = "hunter2"
	s := profile{take: everyField, edit: extraIs(func(e *Extra) { e.Field, e.Value, e.Shows = "note", secret, secret })}.spec()
	r := check(s)
	if idsOf(r) != extraField || strings.Contains(r.String(), secret) {
		t.Errorf("got:\n%s", r)
	}
	if text := check(profile{take: onlyName, edit: extraIs(func(e *Extra) { e.Field, e.Value, e.Shows = "note", secret, secret })}.spec()).String(); strings.Contains(text, secret) {
		t.Errorf("got:\n%s", text)
	}
	bad := profile{take: onlyName, edit: extraIs(func(e *Extra) { e.Field = "a\n\x1b[31mBROKEN" })}.spec()
	if text := check(bad).String(); strings.Contains(text, "\nBROKEN") {
		t.Errorf("a line is forged:\n%s", text)
	}
}

// If the complete application was slow, which an exception accepts, the runs of Prove without
// a defence send no large body either.
func TestSlowBodyAndProve(t *testing.T) {
	shorter(t, 50*time.Millisecond)
	large := map[string]int{}
	Prove(t, func(_ *testing.T, off string) Spec {
		a := newTiny()
		a.HandleFunc(putBig, a.in(func(w http.ResponseWriter, r *http.Request) {
			if r.ContentLength < 0 {
				large[off]++
				time.Sleep(4 * largeTime)
			}
		}))
		a.HandleFunc("GET /zoo", func(w http.ResponseWriter, r *http.Request) {
			if off == "" && who(r) != "root" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			_, _ = w.Write([]byte("the animals"))
		})
		s := a.spec()
		s.Target, s.Routes = Handler(a), a.Routes()
		s.Rules[putBig], s.Rules["GET /zoo"] = access.SignedIn, access.Roles("admin")
		s.Requests[putBig], s.Requests["GET /zoo"] = Request{Body: JSON(record{"a": 1}), MaxBody: mib}, Request{Shows: "animals"}
		s.Exceptions = []Exception{{Route: putBig, Finding: "a very large body took too long", Actors: []string{"anna"}, Reason: "a test", Until: "2999-01-01"}}
		return s
	}, "admin-only")
	if large[""] != 1 || large["admin-only"] != 0 {
		t.Errorf("large bodies: %v", large)
	}
}
