// Package chiroute lists the routes of a chi router as patterns for gohardenx.
//
//	routes, err := chiroute.Routes(app.Router)
//	if err != nil {
//		t.Fatal(err)
//	}
//
// It depends on chi alone.
//
//   - "{id:[0-9]+}" becomes "{id}".
//   - Fixed text around a single parameter is dropped: "/{name}.json" becomes
//     "/{name}". attack.Object.New and Request.Params then give the whole segment,
//     "17.json". Without the ending, the allowed actor is turned away, so the test fails. If another
//     route uses the same name for a whole segment, describe a second attack.Object
//     for this one.
//   - "/files/*" becomes "/files/", with the parameter attack.Tail for the rest.
//   - A path that ends in a slash is exact in chi: "/notes/" becomes "/notes/{$}".
//   - A route for every method, such as that of Handle, has no method.
//
// Route("/notes/{id}", ...) with Get("/", ...) inside is "GET /notes/{id}/{$}". Rules and
// Requests need this key, although chi serves "/notes/17" as well.
//
// Mount("/admin", sub) serves the root of sub at "/admin/" and also at "/admin".
// chi does not list the second address. Routes returns "/admin/{$}", which is always
// served and reaches the same handler.
//
// If a handler that is not a chi router is mounted, its inside is not visible. It
// becomes a prefix for every method, such as "/debug/". This is also so for a router
// inside middleware, as in Mount("/admin", auth(sub)): one rule for "/admin/" then covers
// all of it. Write With(auth).Mount("/admin", sub) or sub.Use(auth) instead, or call
// Routes for sub too and add its routes with the prefix.
//
// # Errors
//
// Routes that have no pattern of their own are an error, and the others are returned
// nevertheless. Do not drop the error: a route that is added later would disappear
// without a word. Its text is stable and sorted, so compare it with what you expect:
//
//	const known = "chiroute: no pattern of its own for\n  GET /{a}-{b}: several parameters in one segment"
//	if err == nil || err.Error() != known {
//		t.Fatal(err)
//	}
package chiroute

import (
	"errors"
	"net/http"
	"reflect"
	"strings"
	"unsafe"

	"github.com/go-chi/chi/v5"
)

// Routes lists the routes of the router and of those mounted in it.
func Routes(r chi.Routes) ([]string, error) {
	if m, ok := r.(*chi.Mux); r == nil || ok && m == nil {
		return nil, errors.New("chiroute: no router")
	}
	return translate("chiroute", walk(r, ""))
}

// walk does what chi.Walk does, but keeps routes for every method in one piece.
func walk(r chi.Routes, parent string) []found {
	var out []found
	for _, route := range r.Routes() {
		path := parent + route.Pattern
		all, every := route.Handlers["*"]
		if route.SubRoutes != nil {
			out = append(out, walk(route.SubRoutes, strings.TrimSuffix(path, "/*"))...)
		}
		// A handler can take the place of a mounted router: Handle("/admin/*", other).
		if every && (route.SubRoutes == nil || !isMount(all)) {
			out = append(out, found{"", path, split(path)})
		}
		for method, h := range route.Handlers {
			// One method can have a handler of its own beside that for all of them.
			if method != "*" && (!every || !same(h, all)) {
				out = append(out, found{method, path, split(path)})
			}
		}
	}
	return out
}

// same reports whether a and b are one value. If in doubt, they are not, because a
// route too many is better than one that is missing.
func same(a, b http.Handler) bool {
	if f, ok := a.(http.HandlerFunc); ok {
		g, ok := b.(http.HandlerFunc)
		return ok && closure(f) == closure(g)
	}
	return reflect.ValueOf(a).Comparable() && a == b
}

// closure tells two functions apart that one function made, such as auth(x) and
// auth(y). Their code is the same, and reflect shows only that.
func closure(f http.HandlerFunc) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&f)) // #nosec G103 -- compared, never followed
}

// mountCode is the code of the handler that Mount registers.
var mountCode = func() uintptr {
	r := chi.NewRouter()
	r.Mount("/", chi.NewRouter())
	return code(r.Routes()[0].Handlers["*"])
}()

func isMount(h http.Handler) bool { return code(h) == mountCode }

func code(h http.Handler) uintptr {
	if c, ok := h.(*chi.ChainHandler); ok { // With(...).Mount
		h = c.Endpoint
	}
	if f, ok := h.(http.HandlerFunc); ok {
		return reflect.ValueOf(f).Pointer()
	}
	return 0
}

// split takes a path apart. An expression may hold slashes and braces.
func split(path string) []segment {
	var out []segment
	var s segment
	for i := 1; i < len(path); i++ {
		switch path[i] {
		case '/':
			out, s = append(out, s), segment{}
		case '*':
			s.below = true
		case '{':
			start, depth := i+1, 1
			for depth > 0 && i+1 < len(path) {
				i++
				switch path[i] {
				case '{':
					depth++
				case '}':
					depth--
				}
			}
			name, _, _ := strings.Cut(path[start:i], ":")
			s.params = append(s.params, name)
		default:
			s.text += path[i : i+1]
		}
	}
	return append(out, s)
}
