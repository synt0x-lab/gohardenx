# Frameworks

gohardenx attacks any `http.Handler`, and any server on your own computer. What it needs from
a framework is the list of its routes. A route that is missing from that list is not tested,
and nothing would tell you. So each adapter names what it cannot translate in an error.

| Framework, tested with | List of routes | How to attack it | Sample |
|---|---|---|---|
| `net/http` of Go 1.26 | `route.Mux` | `attack.Handler(mux)` | [notes](../examples/notes) |
| chi v5.5.0 | `adapters/chiroute` | `attack.Handler(router)` | [chi](../examples/chi) |
| Gin v1.12.0 | `adapters/ginroute` | `attack.Handler(engine)` | [gin](../examples/gin) |
| Echo v5.4.7 | `adapters/echoroute` | `attack.Handler(e)` | [echo](../examples/echo) |
| Echo v4.16.6 | `adapters/echov4route` | `attack.Handler(e)`, and `WithHost` for each `e.Host` | [echov4](../examples/echov4) |
| gorilla/mux v1.8.1 | `adapters/muxroute` | `attack.Handler(router)` | [mux](../examples/mux) |
| go-restful v3.14.0 | `adapters/restfulroute` | `attack.Handler(container)`, or what wraps it | [restful](../examples/restful) |
| Fiber v3.7.0 | `adapters/fiberroute` | `attack.Handler(adaptor.FiberApp(app))` | [fiber](../examples/fiber) |
| Huma v2.41.0 | that of the router below it | `attack.Handler(router)` | [huma](../examples/huma), with chi |

Each adapter and each sample is a Go module of its own. An adapter needs only its framework.

## Known limits

**All of them.** Middleware is not a route. If it answers by itself, such as one that serves
files, add its pattern to `Spec.Routes` by hand. The same goes for the handler of "no such
page", see [below](#the-handler-of-no-such-page). The inside of a handler that is mounted under
a prefix is not visible, unless the table below says otherwise.

| Framework | Limit |
|---|---|
| chi | A router inside middleware, `Mount("/admin", auth(sub))`, is one prefix. |
| Gin | Call `Routes` before the first request, because Gin then changes escaped colons. |
| Echo v5 | HEAD is not listed if the router answers it by itself. |
| Echo v4 | Routes of `e.Host` are an error in `Routes`; use `HostRoutes`. Next to `Any`, a second handler for one method is only listed if it is another function. Routes added to `e.Router()` directly are missing. |
| gorilla/mux | A route with a condition on host, scheme, header, query or a function is an error. The first route that fits wins, and a hidden one is still listed. |
| go-restful | `Container.Handle` and other containers are not listed. Two routes that differ only in `Consumes`, `Produces` or `If` are an error. |
| Fiber v3 | Of the handlers for `Use`, `static` and those for `net/http` and `fasthttp` are listed. Middleware of Fiber that answers by itself (`envvar`, `expvar`, `healthcheck`, `pprof`, `proxy`, `sse`) or hides a handler (`skip`, `timeout`) is an error. **A handler of your own for `Use` that answers by itself is missing without an error.** Routes of `app.Domain` are an error. |
| Huma | The OpenAPI document does not have hidden operations. The list of the router does. The default settings also add `/docs`, `/openapi.json` and similar routes, and each needs a rule. |

## The handler of "no such page"

`NotFound` of chi, `NoRoute` of Gin, `NotFoundHandler` of gorilla/mux and `RouteNotFound` of
Echo are not in the list of routes. If yours only answers 404, nothing is missing. If it serves
something, such as the pages of a front end, add it by hand. `route.Fallback` is the name for it:

- Add `route.Fallback` to `Spec.Routes`.
- Give it a rule: `"GET " + route.Fallback: access.Public`, and in `Requests` a text in `Shows`
  that is on the page. Use `access.Nobody` if it only answers 404. Or put it into
  `Spec.LeftOut`, with a reason.

gohardenx asks for one random address that no route serves. If a route would answer there too,
such as `/`, the result is INCONCLUSIVE, because its answer says nothing about this handler.
The handler serves every method, so gohardenx also tries POST, PUT, PATCH and DELETE.

With `net/http`, there is no such handler. The pattern `/` does the same, and `route.Mux` lists it.

The [chi sample](../examples/chi/fallback_test.go) has a test for this.

## Large bodies

`Request.MaxBody` needs `attack.Handler`. Set it a little above the limit in your code, and count what
your framework limits by itself:

- `adaptor.FiberApp` refuses a body over the `BodyLimit` of Fiber, which is 4 MiB by default. A lower
  `MaxBody` is BROKEN if nothing else limits the body, because Fiber reads up to its own limit.
- `ParseForm` of `net/http` stops at 10 MiB if you set no limit. That counts for forms, and not for
  JSON or files.

## Fiber: in memory or over the network

Fiber does not use `net/http`. `adaptor.FiberApp` translates, and a test in `fiberroute`
compares it with a real server: six methods, ten addresses, three hosts and three sets of
headers. Cookies, `Origin`, `Host`, redirects and several `Set-Cookie` headers were the same.
Only `Content-Length`, the `Content-Type` of an empty answer and the content for HEAD differ.
So `attack.Handler` is enough. `attack.Loopback` works too.

Fiber uses the memory of a request again for the next one. Text that is kept, such as
`c.FormValue("text")`, must be copied with `strings.Clone`, or `Immutable` must be on. In the
sample without the copy, a note turned into the name that somebody else typed into the login
form. **gohardenx did not notice that.** The sample has a test of its own for it.
