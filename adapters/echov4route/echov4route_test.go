package echov4route

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"testing/fstest"

	"github.com/labstack/echo/v4"
)

func echoAnswer(from string) echo.HandlerFunc { return echo.WrapHandler(answer(from)) }

func TestRoutes(t *testing.T) {
	e := echo.New()
	e.RouteNotFound("/*", echoAnswer("not found"))
	e.GET("", echoAnswer("root"))
	e.GET("/notes/:id", echoAnswer("note"))
	e.POST("/notes/:number", echoAnswer("edit note"))
	e.GET("/slash/", echoAnswer("slash"))
	e.GET("noslash", echoAnswer("no slash"))
	e.GET("/export/v:id", echoAnswer("export"))
	e.GET(`/cancel/:id\:cancel`, echoAnswer("cancel"))
	e.GET(`/items\:sort`, echoAnswer("colon"))
	e.GET(`/odd/:a\:b*`, echoAnswer("odd name"))
	e.GET("/files/*", echoAnswer("files"))
	e.Any("/any", echoAnswer("any"))
	e.Any("/both", echoAnswer("both"))
	e.GET("/both", func(c echo.Context) error { return c.String(http.StatusOK, "both, GET") })
	api := e.Group("/api/:tenant", func(h echo.HandlerFunc) echo.HandlerFunc { return h })
	api.Use(func(h echo.HandlerFunc) echo.HandlerFunc { return h })
	api.GET("", echoAnswer("tenant"))
	api.Group("/deep").DELETE("/:id", echoAnswer("deep"))

	got, err := Routes(e)
	id := map[string]string{"id": "17"}
	check(t, e, got, err, []reach{
		{from: "root", pattern: "GET /{$}"},
		{from: "note", pattern: "GET /notes/{id}", fill: id},
		{from: "edit note", pattern: "POST /notes/{number}", fill: map[string]string{"number": "17"}},
		{from: "slash", pattern: "GET /slash/{$}"},
		{from: "no slash", pattern: "GET /noslash"},
		{from: "export", pattern: "GET /export/{id}", fill: map[string]string{"id": "v17"}},
		{from: "cancel", pattern: "GET /cancel/{id}", fill: map[string]string{"id": "17:cancel"}},
		{from: "colon", pattern: "GET /items:sort"},
		// Before a "*", Echo takes the escaped colon as a part of the name.
		{from: "odd name", pattern: `GET /odd/{a\:b*}`, fill: map[string]string{`a\:b*`: "17"}},
		{from: "files", pattern: "GET /files/"},
		{from: "any", pattern: "/any", methods: []string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}},
		{from: "both", pattern: "/both", methods: []string{"POST", "PUT"}},
		{from: "both, GET", pattern: "GET /both"},
		{from: "tenant", pattern: "GET /api/{tenant}", fill: map[string]string{"tenant": "a"}},
		{from: "deep", pattern: "DELETE /api/{tenant}/deep/{id}", fill: map[string]string{"tenant": "a", "id": "1"}},
	})
	if send(e, "GET", "/export/17") != "not found" {
		t.Error("a value without the fixed text must not reach the route")
	}
}

func TestStatic(t *testing.T) {
	e := echo.New()
	e.StaticFS("/assets", fstest.MapFS{"a/b": {Data: []byte("file")}})
	got, err := Routes(e)
	if err != nil || !slices.Equal(got, []string{"GET /assets", "GET /assets/"}) || send(e, "GET", "/assets/a/b") != "file" {
		t.Errorf("got %q, %v", got, err)
	}
}

// Echo v4 answers HEAD only where the application says so.
func TestNoAutomaticHEAD(t *testing.T) {
	e := echo.New()
	e.GET("/a", echoAnswer("a"))
	e.StaticFS("/assets", fstest.MapFS{"a": {Data: []byte("file")}})
	for _, path := range []string{"/a", "/assets/a"} {
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, httptest.NewRequest("HEAD", path, nil))
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("HEAD %s: %d", path, rec.Code)
		}
	}
}

func TestAlmostAny(t *testing.T) {
	e := echo.New()
	e.Match(anyMethods[1:], "/a", echoAnswer("a"))
	got, err := Routes(e)
	if err != nil || len(got) != len(anyMethods)-1 || !slices.Contains(got, "REPORT /a") {
		t.Errorf("got %q, %v", got, err)
	}
}

func TestHost(t *testing.T) {
	e := echo.New()
	e.GET("/a", echoAnswer("main"))
	host := e.Host("api.example.com", func(h echo.HandlerFunc) echo.HandlerFunc { return h })
	host.GET("/a", echoAnswer("api"))
	host.Any("/b/:id", echoAnswer("api b"))
	host.GET("/z", echoAnswer("api z"))
	e.GET("/v*", echoAnswer("part"))
	got, err := Routes(e)
	wantError(t, got, err, []string{"GET /a"}, `echov4route: no pattern of its own for
  /b/:id: only for the host api.example.com
  GET /a: only for the host api.example.com
  GET /v*: a wildcard that is only a part of a segment
  GET /z: only for the host api.example.com`)
	got, err = HostRoutes(e, "api.example.com")
	onHost := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { r.Host = "api.example.com"; e.ServeHTTP(w, r) })
	check(t, onHost, got, err, []reach{
		{from: "api", pattern: "GET /a"},
		{from: "api z", pattern: "GET /z"},
		{from: "api b", pattern: "/b/{id}", fill: map[string]string{"id": "1"}, methods: []string{"GET", "POST"}},
	})
	if _, err := HostRoutes(e, "other"); err == nil {
		t.Error("an unknown host must be an error")
	}
	if _, err := HostRoutes(nil, "other"); err == nil {
		t.Error("no instance must be an error")
	}
}

func TestErrors(t *testing.T) {
	e := echo.New()
	for _, p := range []string{"/ok", "/v/v:id", "/v/w:id", "/assets*", "/any/*/more", "/tail/*more", "/two/:id/:id", `/a\:b:c`, "/{x}"} {
		e.GET(p, echoAnswer(p))
	}
	got, err := Routes(e)
	wantError(t, got, err, []string{"GET /ok", "GET /v/{id}", "GET /{c}"}, `echov4route: no pattern of its own for
  GET /any/*/more: text after the wildcard
  GET /assets*: a wildcard that is only a part of a segment
  GET /tail/*more: a wildcard that is only a part of a segment
  GET /two/:id/:id: the name of a parameter is missing, not allowed or used twice
  GET /v/v:id, GET /v/w:id: all of them become GET /v/{id}
  GET /{x}: a brace or a space in the path`)
	if _, err := Routes(nil); err == nil {
		t.Error("no instance must be an error")
	}
}

// The handler that most methods have is that of Any. It is looked for in a map, so one try
// proves nothing.
func TestAnyWithOwnMethods(t *testing.T) {
	e := echo.New()
	e.Any("/a", echoAnswer("a"))
	own := func(c echo.Context) error { return c.String(http.StatusOK, "own") }
	want := []string{"/a"}
	for _, m := range []string{"DELETE", "GET", "PATCH", "POST", "PUT"} {
		e.Add(m, "/a", own)
		want = append(want, m+" /a")
	}
	slices.Sort(want)
	for range 200 {
		got, err := Routes(e)
		slices.Sort(got)
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("got %q, %v", got, err)
		}
	}
}
