package chiroute

import (
	"net/http"
	"slices"
	"testing"

	"github.com/go-chi/chi/v5"
)

var every = []string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}

func TestRoutes(t *testing.T) {
	r := chi.NewRouter()
	r.NotFound(answer("not found"))
	r.MethodNotAllowed(answer("not allowed"))
	r.Get("/", answer("root"))
	r.Get("/notes/{id}", answer("note"))
	r.Post("/notes/{id}", answer("edit note"))
	r.Get("/slash/", answer("slash"))
	r.Get("/number/{id:[0-9]+}", answer("number"))
	r.Get(`/code/{id:[a-z]{2}}/x`, answer("code"))
	r.Get("/star/{id:a{1}b*}", answer("star"))
	r.Get("/number/{name:[a-z]+}", answer("name"))
	r.Get("/export/{name}.json", answer("export"))
	r.Get("/files/*", answer("files"))
	r.Handle("/any", answer("any"))
	r.HandleFunc("/both", answer("both"))
	r.Method("GET", "/both", http.RedirectHandler("/x", http.StatusFound))
	r.Group(func(r chi.Router) {
		r.Use(func(h http.Handler) http.Handler { return h })
		r.Get("/group", answer("group"))
	})
	r.With(func(h http.Handler) http.Handler { return h }).Get("/with", answer("with"))
	r.Route("/api/{tenant}", func(r chi.Router) {
		r.Get("/", answer("tenant"))
		r.Route("/deep", func(r chi.Router) { r.Delete("/{id}", answer("deep")) })
	})
	admin := chi.NewRouter()
	admin.Get("/", answer("admin"))
	admin.Get("/users", answer("users"))
	r.Mount("/admin", admin)
	r.Mount("/debug", answer("debug"))

	got, err := Routes(r)
	// A redirect has no text of its own.
	got = slices.DeleteFunc(got, func(p string) bool { return p == "GET /both" })
	id := map[string]string{"id": "17"}
	check(t, r, got, err, []reach{
		{from: "root", pattern: "GET /{$}"},
		{from: "note", pattern: "GET /notes/{id}", fill: id},
		{from: "edit note", pattern: "POST /notes/{id}", fill: id},
		{from: "slash", pattern: "GET /slash/{$}"},
		{from: "number", pattern: "GET /number/{id}", fill: id},
		{from: "code", pattern: "GET /code/{id}/x", fill: map[string]string{"id": "ab"}},
		{from: "star", pattern: "GET /star/{id}", fill: map[string]string{"id": "abb"}},
		{from: "name", pattern: "GET /number/{name}", fill: map[string]string{"name": "ab"}},
		{from: "export", pattern: "GET /export/{name}", fill: map[string]string{"name": "17.json"}},
		{from: "files", pattern: "GET /files/"},
		{from: "any", pattern: "/any", methods: every},
		{from: "both", pattern: "/both", methods: []string{"POST", "PUT"}},
		{from: "group", pattern: "GET /group"},
		{from: "with", pattern: "GET /with"},
		{from: "tenant", pattern: "GET /api/{tenant}/{$}", fill: map[string]string{"tenant": "a"}},
		{from: "deep", pattern: "DELETE /api/{tenant}/deep/{id}", fill: map[string]string{"tenant": "a", "id": "1"}},
		{from: "admin", pattern: "GET /admin/{$}"},
		{from: "users", pattern: "GET /admin/users"},
		{from: "debug", pattern: "/debug/", methods: every},
	})
	if send(r, "GET", "/admin") != "admin" || send(r, "GET", "/slash") != "not found" {
		t.Error("chi serves the root of a mounted router without the slash too, but no other route")
	}
	if send(r, "GET", "/export/17") != "not found" {
		t.Error("a value without the ending must not reach the route")
	}
}

type plain struct{}

func (plain) ServeHTTP(http.ResponseWriter, *http.Request) {}

// One method with a handler of its own is not lost beside that for all of them.
func TestOwnHandlerBesideAll(t *testing.T) {
	r := chi.NewRouter()
	r.HandleFunc("/a", answer("all"))
	r.Method("GET", "/a", http.NotFoundHandler())
	r.Method("POST", "/a", plain{})
	r.Handle("/c", plain{})
	r.Get("/c", answer("one"))
	r.Mount("/sub", chi.NewRouter())
	r.Method("GET", "/sub/*", http.NotFoundHandler())
	got, err := Routes(r)
	if want := []string{"/a", "/c", "GET /a", "GET /c", "GET /sub/", "POST /a"}; err != nil || !slices.Equal(got, want) {
		t.Errorf("got %q, %v, want %q", got, err, want)
	}
}

// made returns handlers with the same code.
func made(from string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(from)) })
}

func TestHandlersWithTheSameCode(t *testing.T) {
	r := chi.NewRouter()
	r.Handle("/x", made("all"))
	r.Method("POST", "/x", made("post"))
	r.With(func(h http.Handler) http.Handler { return h }).Handle("/y", made("y"))
	got, err := Routes(r)
	check(t, r, got, err, []reach{
		{from: "all", pattern: "/x", methods: []string{"GET", "PUT"}},
		{from: "post", pattern: "POST /x"},
		{from: "y", pattern: "/y", methods: every},
	})
}

// chi gives everything to a handler in the place of a mounted router. The routes of the
// router stay in the list, because its root is still served.
func TestHandlerOverMount(t *testing.T) {
	r := chi.NewRouter()
	r.Route("/admin", func(r chi.Router) {
		r.Get("/", answer("root"))
		r.Get("/users", answer("users"))
	})
	r.Handle("/admin/*", made("other"))
	sub := chi.NewRouter()
	sub.Get("/a", answer("a"))
	r.With(func(h http.Handler) http.Handler { return h }).Mount("/with", sub)
	got, err := Routes(r)
	if want := []string{"/admin/", "GET /admin/users", "GET /admin/{$}", "GET /with/a"}; err != nil || !slices.Equal(got, want) {
		t.Errorf("got %q, %v, want %q", got, err, want)
	}
	if send(r, "GET", "/admin/users") != "other" || send(r, "GET", "/admin/") != "root" {
		t.Error("chi serves something else than this test assumes")
	}
}

func TestSameNameTwice(t *testing.T) {
	r := chi.NewRouter()
	r.Route("/a/{id}", func(r chi.Router) { r.Get("/b/{id}", answer("b")) })
	got, err := Routes(r)
	wantError(t, got, err, nil, `chiroute: no pattern of its own for
  GET /a/{id}/b/{id}: the name of a parameter is missing, not allowed or used twice`)
}

func TestErrors(t *testing.T) {
	r := chi.NewRouter()
	for _, p := range []string{"/ok", "/{b}-{a}", "/n/{id:[0-9]+}", "/n/{id:[a-z]+}", "/v*", "/x/{}", "/a//b", "/a b"} {
		r.Get(p, answer(p))
	}
	for range 5 { // chi keeps them in maps
		got, err := Routes(r)
		wantError(t, got, err, []string{"GET /n/{id}", "GET /ok"}, `chiroute: no pattern of its own for
  GET /a b: a brace or a space in the path
  GET /a//b: an empty segment
  GET /n/{id:[0-9]+}, GET /n/{id:[a-z]+}: all of them become GET /n/{id}
  GET /v*: a wildcard that is only a part of a segment
  GET /x/{}: the name of a parameter is missing, not allowed or used twice
  GET /{b}-{a}: several parameters in one segment`)
	}
	if _, err := Routes(nil); err == nil {
		t.Error("no router must be an error")
	}
	var none *chi.Mux
	if _, err := Routes(none); err == nil {
		t.Error("an empty pointer must be an error")
	}
}
