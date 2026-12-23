package ginroute

import (
	"net/http"
	"slices"
	"testing"

	"github.com/gin-gonic/gin"
)

func ginAnswer(from string) gin.HandlerFunc { return gin.WrapH(answer(from)) }

func engine() *gin.Engine {
	gin.SetMode(gin.ReleaseMode)
	return gin.New()
}

func TestRoutes(t *testing.T) {
	e := engine()
	e.HandleMethodNotAllowed = true
	e.NoRoute(ginAnswer("not found"))
	e.NoMethod(ginAnswer("not allowed"))
	e.GET("/", ginAnswer("root"))
	e.GET("/notes/:id", ginAnswer("note"))
	e.POST("/notes/:id", ginAnswer("edit note"))
	e.GET("/slash/", ginAnswer("slash"))
	e.GET("/export/v:id", ginAnswer("export"))
	e.GET("/files/*path", ginAnswer("files"))
	e.GET(`/items\:sort`, ginAnswer("colon"))
	e.GET("/json/:id.json", ginAnswer("json"))
	e.Any("/any", ginAnswer("any"))
	each := ginAnswer("each")
	for _, m := range anyMethods {
		e.Handle(m, "/each", each)
	}
	api := e.Group("/api/:tenant", func(*gin.Context) {})
	api.GET("", ginAnswer("tenant"))
	api.Group("/deep").DELETE("/:id", ginAnswer("deep"))

	got, err := Routes(e)
	id := map[string]string{"id": "17"}
	check(t, e, got, err, []reach{
		{from: "root", pattern: "GET /{$}"},
		{from: "note", pattern: "GET /notes/{id}", fill: id},
		{from: "edit note", pattern: "POST /notes/{id}", fill: id},
		{from: "slash", pattern: "GET /slash/{$}"},
		{from: "export", pattern: "GET /export/{id}", fill: map[string]string{"id": "v17"}},
		{from: "files", pattern: "GET /files/{path...}", fill: map[string]string{"path": "a/b"}},
		{from: "colon", pattern: "GET /items:sort"},
		{from: "json", pattern: "GET /json/{id.json}", fill: map[string]string{"id.json": "17"}},
		{from: "any", pattern: "/any", methods: anyMethods},
		{from: "each", pattern: "/each", methods: anyMethods},
		{from: "tenant", pattern: "GET /api/{tenant}", fill: map[string]string{"tenant": "a"}},
		{from: "deep", pattern: "DELETE /api/{tenant}/deep/{id}", fill: map[string]string{"tenant": "a", "id": "1"}},
	})
	if send(e, "GET", "/export/17") != "not found" {
		t.Error("a value without the beginning must not reach the route")
	}
}

// One function made all of these handlers, but they are not one handler.
func TestHandlersWithTheSameCode(t *testing.T) {
	e := engine()
	for _, m := range anyMethods {
		e.Handle(m, "/x", ginAnswer(m))
	}
	got, err := Routes(e)
	var want []reach
	for _, m := range anyMethods {
		want = append(want, reach{from: m, pattern: m + " /x"})
	}
	check(t, e, got, err, want)
}

// Not every method, or one with another handler: nothing is joined.
func TestAlmostAny(t *testing.T) {
	e := engine()
	for i, m := range anyMethods {
		if i > 0 {
			e.Handle(m, "/most", ginAnswer("most"))
		}
		if m == http.MethodDelete {
			e.Handle(m, "/other", func(*gin.Context) {})
		} else {
			e.Handle(m, "/other", ginAnswer("other"))
		}
	}
	e.Handle("PROPFIND", "/dav", ginAnswer("dav"))
	got, err := Routes(e)
	if err != nil || len(got) != 2*len(anyMethods) || !slices.Contains(got, "PROPFIND /dav") || slices.Contains(got, "/most") || slices.Contains(got, "/other") {
		t.Errorf("got %q, %v", got, err)
	}
}

// The limit that the documentation puts first. A request reaches the wrong address,
// so the allowed actor is turned away.
func TestEscapedColonAfterFirstRequest(t *testing.T) {
	e := engine()
	e.GET(`/items\:sort`, ginAnswer("colon"))
	before, _ := Routes(e)
	send(e, "GET", "/")
	after, err := Routes(e)
	if err != nil || !slices.Equal(before, []string{"GET /items:sort"}) || !slices.Equal(after, []string{"GET /{sort}"}) {
		t.Errorf("before %q, after %q, %v", before, after, err)
	}
	if send(e, "GET", "/17") == "colon" {
		t.Error("the wrong address reaches the route")
	}
}

func TestErrors(t *testing.T) {
	e := engine()
	for _, p := range []string{"/ok", "/n/v:id", "/n/w:id", "/a b"} {
		e.GET(p, ginAnswer(p))
	}
	for range 20 { // the adapter keeps them in maps
		got, err := Routes(e)
		wantError(t, got, err, []string{"GET /n/{id}", "GET /ok"}, `ginroute: no pattern of its own for
  GET /a b: a brace or a space in the path
  GET /n/v:id, GET /n/w:id: all of them become GET /n/{id}`)
	}
	if _, err := Routes(nil); err == nil {
		t.Error("no engine must be an error")
	}
}
