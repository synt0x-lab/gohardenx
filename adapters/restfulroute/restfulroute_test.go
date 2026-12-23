package restfulroute

import (
	"io"
	"net/http"
	"slices"
	"testing"

	"github.com/emicklei/go-restful/v3"
)

func to(from string) restful.RouteFunction {
	return func(_ *restful.Request, w *restful.Response) { _, _ = io.WriteString(w, from) }
}

func container() *restful.Container {
	c := restful.NewContainer()
	root := new(restful.WebService)
	root.Route(root.GET("/").To(to("root")))
	root.Route(root.GET("/files/{path:*}").To(to("files")))
	root.Route(root.GET("/plain/").To(to("plain")))
	c.Add(root)
	notes := new(restful.WebService).Path("/notes").Consumes("application/json").Produces("application/json")
	notes.Route(notes.GET("").To(to("list")))
	notes.Route(notes.GET("/{id}").To(to("note")))
	notes.Route(notes.DELETE("/{id}").To(to("delete")))
	notes.Route(notes.GET("/number/{id:[0-9]{2}}").To(to("number")))
	c.Add(notes)
	tenant := new(restful.WebService).Path("/api/{tenant}")
	tenant.Route(tenant.GET("/x/{id}").To(to("tenant")))
	c.Add(tenant)
	return c
}

func want() []reach {
	return []reach{
		{from: "root", pattern: "GET /{$}"},
		{from: "files", pattern: "GET /files/{path...}", fill: map[string]string{"path": "a/b"}},
		{from: "plain", pattern: "GET /plain"},
		{from: "list", pattern: "GET /notes"},
		{from: "note", pattern: "GET /notes/{id}", fill: map[string]string{"id": "17"}},
		{from: "delete", pattern: "DELETE /notes/{id}", fill: map[string]string{"id": "17"}},
		{from: "number", pattern: "GET /notes/number/{id}", fill: map[string]string{"id": "17"}},
		{from: "tenant", pattern: "GET /api/{tenant}/x/{id}", fill: map[string]string{"tenant": "a", "id": "17"}},
	}
}

func TestRoutes(t *testing.T) {
	c := container()
	got, err := Routes(c)
	check(t, c, got, err, want())
	if send(c, "GET", "/notes/17/") != "note" {
		t.Error("go-restful does not ignore the slash at the end")
	}

	c = container()
	c.Router(restful.RouterJSR311{})
	got, err = Routes(c)
	check(t, c, got, err, want())
}

// Only the curly router knows custom verbs and looks at one segment at a time.
func TestCurly(t *testing.T) {
	c := restful.NewContainer()
	ws := new(restful.WebService).Path("/a")
	ws.Route(ws.POST("/b/{id}:cancel").To(to("cancel")))
	ws.Route(ws.GET("/dot/{id:.+}/x").To(to("dot")))
	ws.Route(ws.GET("/star/{id:[a-z]*}/x").To(to("star")))
	ws.Route(ws.GET("/end/{id:[0-9]*}").To(to("end")))
	c.Add(ws)
	got, err := Routes(c)
	check(t, c, got, err, []reach{
		{from: "cancel", pattern: "POST /a/b/{id}", fill: map[string]string{"id": "17:cancel"}},
		{from: "dot", pattern: "GET /a/dot/{id}/x", fill: map[string]string{"id": "17"}},
		{from: "star", pattern: "GET /a/star/{id}/x", fill: map[string]string{"id": "ab"}},
		{from: "end", pattern: "GET /a/end/{id...}", fill: map[string]string{"id": "17/b/c"}},
	})
	c.Router(restful.RouterJSR311{})
	_, err = Routes(c)
	if err == nil || err.Error() != "restfulroute: no pattern of its own for\n  GET /a/dot/{id:.+}/x: text after the wildcard" {
		t.Errorf("with the other router: %v", err)
	}
}

// Each container has routes of its own.
func TestContainers(t *testing.T) {
	other := restful.NewContainer()
	ws := new(restful.WebService).Path("/admin")
	ws.Route(ws.GET("/users").To(to("users")))
	other.Add(ws)
	got, err := Routes(other)
	check(t, other, got, err, []reach{{from: "users", pattern: "GET /admin/users"}})
	got, err = Routes(container())
	if err != nil || slices.Contains(got, "GET /admin/users") {
		t.Errorf("got %q, %v", got, err)
	}
}

func TestErrors(t *testing.T) {
	c := restful.NewContainer()
	ws := new(restful.WebService).Path("/a")
	condition := func(*http.Request) bool { return true }
	ws.Route(ws.GET("/ok").To(to("ok")))
	ws.Route(ws.POST("/import").Consumes("application/json").To(to("json")))
	ws.Route(ws.POST("/import").Consumes("text/csv").Produces("text/plain").To(to("csv")))
	ws.Route(ws.GET("/if").If(condition).To(to("one")))
	ws.Route(ws.GET("/if").If(condition).To(to("two")))
	ws.Route(ws.GET("/v{id}").To(to("fixed")))
	ws.Route(ws.GET("/two/{a}-{b}").To(to("two")))
	ws.Route(ws.GET("/n/{id:[0-9]+}").To(to("n")))
	ws.Route(ws.GET("/n/{id:[a-z]+}").To(to("n")))
	ws.Route(ws.GET("/mid/{p:*}/x").To(to("mid")))
	ws.Route(ws.GET("/open/{id").To(to("open")))
	c.Add(ws)
	got, err := Routes(c)
	wantError(t, got, err, []string{"GET /a/if", "GET /a/n/{id}", "GET /a/ok", "POST /a/import"}, `restfulroute: no pattern of its own for
  GET /a/if (with a condition), GET /a/if (with a condition) (number 2): all of them become GET /a/if
  GET /a/mid/{p:*}/x: text after the wildcard
  GET /a/n/{id:[0-9]+}, GET /a/n/{id:[a-z]+}: all of them become GET /a/n/{id}
  GET /a/open/{id: a brace or a space in the path
  GET /a/two/{a}-{b}: a brace or a space in the path
  GET /a/v{id}: a brace or a space in the path
  POST /a/import (consumes application/json), POST /a/import (consumes text/csv) (produces text/plain): all of them become POST /a/import`)
	if _, err := Routes(nil); err == nil {
		t.Error("no container must be an error")
	}
}

func TestBracesInAnExpression(t *testing.T) {
	if s := split("/{id:[0-9]{2}}:go", true); len(s) != 1 || s[0].text != ":go" || !slices.Equal(s[0].params, []string{"id"}) {
		t.Errorf("got %+v", s)
	}
}

// The limit that the documentation tells.
func TestHandleIsNotListed(t *testing.T) {
	c := container()
	c.Handle("/extra", answer("extra"))
	got, err := Routes(c)
	if err != nil || slices.Contains(got, "/extra") || send(c, "GET", "/extra") != "extra" {
		t.Errorf("got %q, %v", got, err)
	}
}
