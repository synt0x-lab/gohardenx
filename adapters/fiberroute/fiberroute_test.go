package fiberroute

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"testing"
	"testing/fstest"

	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/adaptor"
	"github.com/gofiber/fiber/v3/middleware/compress"
	"github.com/gofiber/fiber/v3/middleware/cors"
	"github.com/gofiber/fiber/v3/middleware/csrf"
	"github.com/gofiber/fiber/v3/middleware/envvar"
	"github.com/gofiber/fiber/v3/middleware/etag"
	"github.com/gofiber/fiber/v3/middleware/expvar"
	"github.com/gofiber/fiber/v3/middleware/favicon"
	"github.com/gofiber/fiber/v3/middleware/healthcheck"
	"github.com/gofiber/fiber/v3/middleware/helmet"
	"github.com/gofiber/fiber/v3/middleware/limiter"
	"github.com/gofiber/fiber/v3/middleware/logger"
	"github.com/gofiber/fiber/v3/middleware/pprof"
	"github.com/gofiber/fiber/v3/middleware/proxy"
	recoverer "github.com/gofiber/fiber/v3/middleware/recover"
	"github.com/gofiber/fiber/v3/middleware/redirect"
	"github.com/gofiber/fiber/v3/middleware/requestid"
	"github.com/gofiber/fiber/v3/middleware/session"
	"github.com/gofiber/fiber/v3/middleware/skip"
	"github.com/gofiber/fiber/v3/middleware/sse"
	"github.com/gofiber/fiber/v3/middleware/static"
	"github.com/gofiber/fiber/v3/middleware/timeout"
	"github.com/valyala/fasthttp"
)

var every = []string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}

func fiberAnswer(from string) fiber.Handler {
	return func(c fiber.Ctx) error { return c.SendString(from) }
}

func next(c fiber.Ctx) error { return c.Next() }

func TestRoutes(t *testing.T) {
	app := fiber.New()
	app.Use(next)
	app.Use("/api", next)
	app.Get("/", fiberAnswer("root"))
	app.Get("/notes/:id", fiberAnswer("note"))
	app.Post("/notes/:number", fiberAnswer("edit note"))
	app.Get("/slash/", fiberAnswer("slash"))
	app.Get("noslash", fiberAnswer("no slash"))
	app.Get("/number/:id<int>", fiberAnswer("number"))
	app.Get(`/code/:id<regex(^[a-z]{2}$)>/x`, fiberAnswer("code"))
	app.Get("/export/v:id", fiberAnswer("export"))
	app.Get("/page/:name.json", fiberAnswer("page"))
	app.Get(`/items\:sort`, fiberAnswer("colon"))
	app.Get(`/escaped/:id<regex(^a\>b[/]?$)>`, fiberAnswer("escaped"))
	app.Get("/double/x::id", fiberAnswer("double"))
	app.Get("/maybe/:id?", fiberAnswer("maybe"))
	app.Get("/part/v:id?", fiberAnswer("part"))
	app.Get("/files/*", fiberAnswer("files"))
	app.Get("/more/+", fiberAnswer("more"))
	app.All("/any", fiberAnswer("any"))
	app.Get("/Upper/:ID", fiberAnswer("upper"))
	app.Add([]string{"GET", "POST"}, "/two", fiberAnswer("two"))
	app.Group("/api/:tenant", next).Get("/", fiberAnswer("tenant")).Delete("/deep/:id", fiberAnswer("deep"))
	app.Get("/chain", next)
	app.Get("/chain", fiberAnswer("chain"))
	inner := fiber.New()
	inner.Post("/:id", fiberAnswer("inner"))
	sub := fiber.New()
	sub.Get("/", fiberAnswer("sub"))
	sub.Use("/inner", inner)
	app.Use("/sub", sub)
	sub.Get("/late", fiberAnswer("late"))

	got, err := Routes(app)
	id := map[string]string{"id": "17"}
	check(t, adaptor.FiberApp(app), got, err, []reach{
		{from: "root", pattern: "GET /{$}"},
		{from: "note", pattern: "GET /notes/{id}", fill: id},
		{from: "edit note", pattern: "POST /notes/{number}", fill: map[string]string{"number": "17"}},
		{from: "slash", pattern: "GET /slash"},
		{from: "no slash", pattern: "GET /noslash"},
		{from: "number", pattern: "GET /number/{id}", fill: id},
		{from: "code", pattern: "GET /code/{id}/x", fill: map[string]string{"id": "ab"}},
		{from: "export", pattern: "GET /export/{id}", fill: map[string]string{"id": "v17"}},
		{from: "page", pattern: "GET /page/{name}", fill: map[string]string{"name": "a.json"}},
		{from: "colon", pattern: "GET /items:sort"},
		{from: "escaped", pattern: "GET /escaped/{id}", fill: map[string]string{"id": "a>b"}},
		{from: "double", pattern: "GET /double/{id}", fill: map[string]string{"id": "x:17"}},
		{from: "maybe", pattern: "GET /maybe"},
		{from: "maybe", pattern: "GET /maybe/{id}", fill: id},
		{from: "part", pattern: "GET /part/{id}", fill: map[string]string{"id": "v"}},
		{from: "files", pattern: "GET /files/"},
		{from: "more", pattern: "GET /more/"},
		{from: "any", pattern: "/any", methods: []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}},
		{from: "upper", pattern: "GET /Upper/{ID}", fill: map[string]string{"ID": "17"}},
		{from: "two", pattern: "GET /two"},
		{from: "two", pattern: "POST /two"},
		{from: "tenant", pattern: "GET /api/{tenant}", fill: map[string]string{"tenant": "a"}},
		{from: "deep", pattern: "DELETE /api/{tenant}/deep/{id}", fill: map[string]string{"tenant": "a", "id": "1"}},
		{from: "chain", pattern: "GET /chain"},
		{from: "sub", pattern: "GET /sub"},
		{from: "late", pattern: "GET /sub/late"},
		{from: "inner", pattern: "POST /sub/inner/{id}", fill: id},
	})
	again, err := Routes(app)
	if err != nil || !slices.Equal(got, again) {
		t.Errorf("the second call gives %q, %v", again, err)
	}
}

func TestStrictRouting(t *testing.T) {
	app := fiber.New(fiber.Config{StrictRouting: true})
	app.Get("/a/", fiberAnswer("slash"))
	app.Get("/a", fiberAnswer("none"))
	app.Get("/b/:id/", fiberAnswer("b"))
	got, err := Routes(app)
	check(t, adaptor.FiberApp(app), got, err, []reach{
		{from: "slash", pattern: "GET /a/{$}"},
		{from: "none", pattern: "GET /a"},
		{from: "b", pattern: "GET /b/{id}/{$}", fill: map[string]string{"id": "1"}},
	})
}

// An app with few methods of its own: one for all of them is not a route of All.
func TestFewMethods(t *testing.T) {
	app := fiber.New(fiber.Config{RequestMethods: []string{"GET", "HEAD", "POST"}})
	app.Add([]string{"GET", "HEAD", "POST"}, "/:id?", fiberAnswer("few"))
	id := map[string]string{"id": "17"}
	got, err := Routes(app)
	check(t, adaptor.FiberApp(app), got, err, []reach{
		{from: "few", pattern: "GET /{$}"}, {from: "few", pattern: "GET /{id}", fill: id},
		{from: "few", pattern: "HEAD /{$}"}, {from: "few", pattern: "HEAD /{id}", fill: id},
		{from: "few", pattern: "POST /{$}"}, {from: "few", pattern: "POST /{id}", fill: id},
	})
}

func TestUseWithStrictRouting(t *testing.T) {
	app := fiber.New(fiber.Config{StrictRouting: true})
	app.Use("/a/", http.HandlerFunc(answer("a")))
	app.Use("/b/*", http.HandlerFunc(answer("b")))
	got, err := Routes(app)
	check(t, adaptor.FiberApp(app), got, err, []reach{
		{from: "a", pattern: "/a/", methods: every},
		{from: "b", pattern: "/b/", methods: every},
	})
}

func TestUse(t *testing.T) {
	app := fiber.New()
	app.Use("/static", static.New("", static.Config{FS: fstest.MapFS{"a/b": {Data: []byte("file")}}}))
	app.Use("/http", http.HandlerFunc(answer("http")))
	app.Use("/adaptor", adaptor.HTTPHandler(answer("adaptor")))
	app.Use("/fast", fasthttp.RequestHandler(func(c *fasthttp.RequestCtx) { c.WriteString("fast") })) //nolint:errcheck,gosec // it cannot fail
	app.Use(adaptor.HTTPMiddleware(func(h http.Handler) http.Handler { return h }))
	got, err := Routes(app)
	check(t, adaptor.FiberApp(app), got, err, []reach{
		{from: "file", pattern: "GET /static/"},
		{from: "http", pattern: "/http/", methods: every},
		{from: "adaptor", pattern: "/adaptor/", methods: every},
		{from: "fast", pattern: "/fast/", methods: []string{"GET", "POST"}},
	})

	app = fiber.New()
	app.Use(healthcheck.New())
	app.Use("/x", pprof.New())
	app.Use(static.New("."))
	got, err = Routes(app)
	wantError(t, got, err, []string{"GET /"}, `fiberroute: no pattern of its own for
  /: the middleware healthcheck answers by itself or hides its handler
  /x: the middleware pprof answers by itself or hides its handler`)
}

// Everything that comes with Fiber for Use is either known to pass requests on, or it is
// listed, or it is an error.
func TestMiddleware(t *testing.T) {
	proxy.WithSecurityPolicy(proxy.SecurityPolicy{AllowPrivateIPs: true})
	next := func(c fiber.Ctx) error { return c.Next() }
	never := func(fiber.Ctx) bool { return false }
	app := fiber.New()
	for _, h := range []fiber.Handler{
		envvar.New(), expvar.New(), expvar.New(), healthcheck.New(), pprof.New(), sse.New(sse.Config{Handler: func(fiber.Ctx, *sse.Stream) error { return nil }}),
		proxy.Balancer(proxy.Config{Servers: []string{"http://127.0.0.1"}}), proxy.Forward("http://127.0.0.1"),
		proxy.BalancerForward([]string{"http://127.0.0.1"}), proxy.DomainForward("a.example.com", "http://127.0.0.1"),
		skip.New(next, never), timeout.New(next),
	} {
		app.Use("/m", h)
	}
	app.Use("/two", static.New("."), pprof.New())
	got, err := Routes(app)
	wantError(t, got, err, []string{"GET /two/"}, `fiberroute: no pattern of its own for
  /m: the middleware envvar answers by itself or hides its handler
  /m: the middleware expvar answers by itself or hides its handler (2 times)
  /m: the middleware healthcheck answers by itself or hides its handler
  /m: the middleware pprof answers by itself or hides its handler
  /m: the middleware proxy answers by itself or hides its handler (4 times)
  /m: the middleware skip answers by itself or hides its handler
  /m: the middleware sse answers by itself or hides its handler
  /m: the middleware timeout answers by itself or hides its handler
  /two: the middleware pprof answers by itself or hides its handler`)

	app = fiber.New()
	for _, h := range []fiber.Handler{
		compress.New(), cors.New(), csrf.New(), etag.New(), favicon.New(), helmet.New(), limiter.New(), logger.New(),
		recoverer.New(), redirect.New(redirect.Config{RuleList: []redirect.Rule{{From: "/old", To: "/a"}}}), requestid.New(), session.New(), next,
	} {
		app.Use(h)
	}
	app.Get("/a", fiberAnswer("a"))
	if got, err := Routes(app); err != nil || !slices.Equal(got, []string{"GET /a"}) {
		t.Errorf("got %q, %v", got, err)
	}
}

// The list must name what this version of Fiber has, so nobody keeps a name that is gone.
func TestPassingExists(t *testing.T) {
	file, _ := runtime.FuncForPC(reflect.ValueOf(static.New).Pointer()).FileLine(reflect.ValueOf(static.New).Pointer())
	dir := filepath.Dir(filepath.Dir(file))
	for _, name := range passing {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Error(err)
		}
	}
}

// Fiber adds HEAD for GET, but one of the application itself has a handler of its own.
func TestHEAD(t *testing.T) {
	app := fiber.New()
	app.Get("/a", fiberAnswer("a"))
	app.Get("/b", fiberAnswer("b"))
	app.Head("/b", fiberAnswer("b"))
	got, err := Routes(app)
	if err != nil || !slices.Equal(got, []string{"GET /a", "GET /b", "HEAD /b"}) {
		t.Errorf("got %q, %v", got, err)
	}
	rec := httptest.NewRecorder()
	adaptor.FiberApp(app)(rec, httptest.NewRequest("HEAD", "/a", nil))
	if rec.Code != http.StatusOK {
		t.Error("Fiber does not answer HEAD")
	}
}

func TestErrors(t *testing.T) {
	app := fiber.New()
	for _, p := range []string{"/ok", "/two/:a-:b", "/v:id", "/w:id", "/x*", "/any/*/more", "/wild/*/:id?", "/:x:y", "/m/:a?/b", "/a b", "/{x}", "/same", "/same/", "/t/:id/:id"} {
		app.Get(p, fiberAnswer(p))
	}
	host := app.Domain("api.example.com")
	host.Get("/host", fiberAnswer("host"))
	host.Use("/files", static.New("."))
	mounted := fiber.New()
	mounted.Get("/m", fiberAnswer("m"))
	host.Use("/sub", mounted)
	app.Use("/o/:id?", http.NotFoundHandler())
	got, err := Routes(app)
	wantError(t, got, err, []string{"GET /ok", "GET /same", "GET /{id}"}, `fiberroute: no pattern of its own for
  /files (Use): only for some hosts
  /o/:id? (Use): an optional parameter before the end
  GET /:x:y: several parameters in one segment
  GET /a b: a brace or a space in the path
  GET /any/*/more: text after the wildcard
  GET /host: only for some hosts
  GET /m/:a?/b: an optional parameter before the end
  GET /same, GET /same/: all of them become GET /same
  GET /sub/m: only for some hosts
  GET /t/:id/:id: the name of a parameter is missing, not allowed or used twice
  GET /two/:a-:b: several parameters in one segment
  GET /v:id, GET /w:id: all of them become GET /{id}
  GET /wild/*/:id?: text after the wildcard
  GET /x*: a wildcard that is only a part of a segment
  GET /{x}: a brace or a space in the path`)
	if _, err := Routes(nil); err == nil {
		t.Error("no app must be an error")
	}
}
