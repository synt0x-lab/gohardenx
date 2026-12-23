package muxroute

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/gorilla/mux"
)

var every = []string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "ODD"}

func TestRoutes(t *testing.T) {
	r := mux.NewRouter()
	r.NotFoundHandler = answer("not found")
	r.Handle("/", answer("root")).Methods("GET")
	r.Handle("/notes/{id}", answer("note")).Methods("GET")
	r.Handle("/notes/{id}", answer("edit note")).Methods("post", "PUT", "PUT")
	r.Handle("/slash/", answer("slash")).Methods("GET")
	r.Handle("/number/{id:[0-9]+}", answer("number")).Methods("GET")
	r.Handle("/number/{name:[a-z]{2}}", answer("name")).Methods("GET")
	r.Handle("/export/{name}.json", answer("export")).Methods("GET")
	r.Handle("/tree/{path:.*}", answer("tree")).Methods("GET")
	r.Handle("/any", answer("any"))
	r.PathPrefix("/static/").Handler(answer("static")).Methods("GET")
	r.PathPrefix("/loose").Handler(answer("loose")).Methods("GET")
	r.PathPrefix("/deep/{id}").Handler(answer("deep"))
	api := r.PathPrefix("/api/{tenant}").Methods("GET", "DELETE").Subrouter()
	api.Handle("", answer("tenant")).Methods("GET")
	api.PathPrefix("/more").Subrouter().Handle("/{id}", answer("more")).Methods("DELETE", "POST")
	inner := mux.NewRouter()
	inner.Handle("/inner/{id}", answer("inner")).Methods("GET")
	r.PathPrefix("/inner/").Handler(inner)
	r.PathPrefix("/opaque/").Handler(http.StripPrefix("/opaque", inner))
	r.Path("/only/for/{addresses}").BuildOnly()
	r.PathPrefix("/links").BuildOnly().Subrouter().Handle("/dead", answer("dead"))
	methods := mux.NewRouter()
	methods.Handle("/m/x", answer("m"))
	r.PathPrefix("/m/").Methods("GET").Handler(methods)
	r.PathPrefix("/below/{path:.*}").Handler(answer("below")).Methods("GET")
	r.Methods("REPORT").Handler(answer("everywhere"))

	got, err := Routes(r)
	got = slices.DeleteFunc(got, func(p string) bool { return p == "/opaque/" })
	id := map[string]string{"id": "17"}
	check(t, r, got, err, []reach{
		{from: "root", pattern: "GET /{$}"},
		{from: "note", pattern: "GET /notes/{id}", fill: id},
		{from: "edit note", pattern: "POST /notes/{id}", fill: id},
		{from: "edit note", pattern: "PUT /notes/{id}", fill: id},
		{from: "slash", pattern: "GET /slash/{$}"},
		{from: "number", pattern: "GET /number/{id}", fill: id},
		{from: "name", pattern: "GET /number/{name}", fill: map[string]string{"name": "ab"}},
		{from: "export", pattern: "GET /export/{name}", fill: map[string]string{"name": "17.json"}},
		{from: "tree", pattern: "GET /tree/{path...}", fill: map[string]string{"path": "a/b"}},
		{from: "any", pattern: "/any", methods: every},
		{from: "static", pattern: "GET /static/"},
		{from: "loose", pattern: "GET /loose/"},
		{from: "deep", pattern: "/deep/{id}/", fill: id, methods: every},
		{from: "tenant", pattern: "GET /api/{tenant}", fill: map[string]string{"tenant": "a"}},
		{from: "more", pattern: "DELETE /api/{tenant}/more/{id}", fill: map[string]string{"tenant": "a", "id": "1"}},
		{from: "m", pattern: "GET /m/x"},
		{from: "below", pattern: "GET /below/{path...}", fill: map[string]string{"path": "a/b"}},
		{from: "everywhere", pattern: "REPORT /"},
		{from: "inner", pattern: "GET /inner/{id}", fill: id},
	})
	if send(r, "GET", "/loosely") != "loose" || send(r, "GET", "/export/17") == "export" {
		t.Error("mux serves something else than the documentation says")
	}
}

func TestStrictSlash(t *testing.T) {
	r := mux.NewRouter().StrictSlash(true)
	r.Handle("/a/", answer("a"))
	r.Handle("/b", answer("b"))
	got, err := Routes(r)
	check(t, r, got, err, []reach{
		{from: "a", pattern: "/a/{$}", methods: every},
		{from: "b", pattern: "/b", methods: every},
	})
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest("GET", "/a", nil))
	if rec.Code != http.StatusMovedPermanently {
		t.Errorf("the other form: %d", rec.Code)
	}
}

// The first route that fits wins. The hidden one stays in the list.
func TestOrder(t *testing.T) {
	r := mux.NewRouter()
	r.Handle("/notes/{id}", answer("note"))
	r.Handle("/notes/new", answer("new"))
	got, err := Routes(r)
	if err != nil || !slices.Equal(got, []string{"/notes/new", "/notes/{id}"}) || send(r, "GET", "/notes/new") != "note" {
		t.Errorf("got %q, %v", got, err)
	}
}

func TestErrors(t *testing.T) {
	r := mux.NewRouter()
	h := answer("x")
	r.Handle("/ok", h)
	r.Handle("/host", h).Host("api.example.com")
	r.Handle("/header", h).Headers("X-A", "1").Methods("GET", "POST", "GET")
	r.Handle("/headers", h).HeadersRegexp("X-A", "1").Schemes("https").Schemes("http")
	r.Handle("/query", h).Queries("a", "{b}")
	r.Handle("/function", h).MatcherFunc(func(*http.Request, *mux.RouteMatch) bool { return true })
	r.Host("{sub}.example.com").Subrouter().Handle("/below", h)
	r.Handle("/two/{a}-{b}", h)
	r.Handle("/n/{id:[0-9]+}", h)
	r.Handle("/n/{id:[a-z]+}", h)
	r.Handle("/mid/{p:.+}/x", h)
	r.Handle("/v{rest:.*}", h)
	r.Handle("/none", h).Methods("GET").Methods("POST")
	r.Path("/empty")
	r.Path("").Handler(h)
	r.Path("/a").Subrouter().Handle("/b", h)
	r.PathPrefix("/c/").Subrouter().Handle("", h)
	r.Handle("bad", h)
	other := mux.NewRouter()
	other.Handle("/other", h)
	r.PathPrefix("/mount").Handler(other)
	secured := mux.NewRouter()
	secured.Handle("/tls", h)
	r.Schemes("https").Handler(secured)
	got, err := Routes(r)
	wantError(t, got, err, []string{"/n/{id}", "/ok"}, `muxroute: no pattern of its own for
  (empty): its path does not fit the route above it
  /a/b: its path does not fit the route above it
  /below: depends on the host
  /c: its path does not fit the route above it
  /empty: it has no handler
  /function: depends on a function
  /headers: depends on a header and the scheme
  /host: depends on the host
  /mid/{p:.+}/x: text after the wildcard
  /n/{id:[0-9]+}, /n/{id:[a-z]+}: all of them become /n/{id}
  /none: no method fits all of its conditions
  /other: its path does not fit the route above it
  /query: depends on the query
  /tls: depends on the scheme
  /two/{a}-{b}: several parameters in one segment
  /v{rest:.*}: a wildcard that is only a part of a segment
  GET /header: depends on a header
  POST /header: depends on a header
  a route that never answers: mux: path must start with a slash, got "bad"`)
	if _, err := Routes(nil); err == nil {
		t.Error("no router must be an error")
	}
}

// A condition that a later version of mux adds must not be overlooked.
func TestUnknownCondition(t *testing.T) {
	name := kinds["headerMatcher"]
	delete(kinds, "headerMatcher")
	defer func() { kinds["headerMatcher"] = name }()
	r := mux.NewRouter()
	r.Handle("/ok", answer("ok"))
	r.Handle("/a", answer("a")).Headers("X-A", "1")
	if got, err := Routes(r); got != nil || err == nil || err.Error() != "muxroute: this version of gorilla/mux is not supported" {
		t.Errorf("got %q, %v", got, err)
	}
}

func TestHoldsSlash(t *testing.T) {
	for expression, want := range map[string]bool{
		"": false, "[0-9]+": false, "[^/]+": false, `\w+`: false, "a|b": false,
		".*": true, "(?s).": true, "[^.]+": true, "[+-9]": true, "a/b": true, "(?:x|(?:a/)+)": true, `\W`: true,
	} {
		if holdsSlash(expression) != want {
			t.Errorf("%q: got %v", expression, !want)
		}
	}
}
