// Package ginroute lists the routes of a Gin engine as patterns for gohardenx.
//
// Call Routes before the engine answers its first request. Gin then replaces an
// escaped colon ("\:") by a plain one in its own list. After that, the fixed text
// "/items\:sort" looks like "/items" with the parameter "sort", and nothing can tell
// them apart. The attack does not reach such a route, so the allowed actor is
// turned away and the test fails.
//
//	routes, err := ginroute.Routes(app.Engine)
//	if err != nil {
//		t.Fatal(err)
//	}
//
// It depends on Gin alone. A scanner that reads the whole module graph may report
// klauspost/compress or rsc.io/pdf. This package does not compile them in.
//
//   - ":id" becomes "{id}". Gin takes everything up to the next slash as the name.
//   - Fixed text before a parameter is dropped: "/v:id" becomes "/{id}".
//     attack.Object.New and Request.Params then give the whole segment, "v17". Without
//     the beginning, the allowed actor is turned away, so the test fails. If another
//     route uses the same name for a whole segment, describe a second attack.Object
//     for this one.
//   - "/files/*path" becomes "/files/{path...}". Give the value without the slash at
//     the beginning that c.Param returns.
//   - A path that ends in a slash is exact in Gin: "/notes/" becomes "/notes/{$}".
//   - A route of Any has no method. The same handler, registered for each of these nine
//     methods one by one, looks alike, also if the middleware differs: Gin lists only
//     the last handler.
//
// NoRoute and NoMethod are no routes. Static also registers a route for HEAD.
//
// # Errors
//
// Two routes that would get the same pattern are an error, and the others are returned
// nevertheless. Do not drop the error: a route that is added later would disappear
// without a word. Its text is stable and sorted, so compare it with what you expect:
//
//	const known = "ginroute: no pattern of its own for\n  GET /:id, GET /v:id: all of them become GET /{id}"
//	if err == nil || err.Error() != known {
//		t.Fatal(err)
//	}
package ginroute

import (
	"errors"
	"net/http"
	"strings"
	"unsafe"

	"github.com/gin-gonic/gin"
)

// anyMethods are those that Any registers.
var anyMethods = []string{
	http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodHead,
	http.MethodOptions, http.MethodDelete, http.MethodConnect, http.MethodTrace,
}

// Routes lists the routes of the engine.
func Routes(e *gin.Engine) ([]string, error) {
	if e == nil {
		return nil, errors.New("ginroute: no engine")
	}
	byPath := map[string]map[string]gin.RouteInfo{}
	for _, r := range e.Routes() {
		if byPath[r.Path] == nil {
			byPath[r.Path] = map[string]gin.RouteInfo{}
		}
		byPath[r.Path][r.Method] = r
	}
	var out []found
	for path, methods := range byPath {
		if isAny(methods) {
			out = append(out, found{"", path, split(path)})
			for _, m := range anyMethods {
				delete(methods, m)
			}
		}
		for m := range methods {
			out = append(out, found{m, path, split(path)})
		}
	}
	return translate("ginroute", out)
}

// isAny reports whether one handler serves all the methods.
func isAny(methods map[string]gin.RouteInfo) bool {
	first := methods[http.MethodGet]
	for _, m := range anyMethods {
		r, ok := methods[m]
		if !ok || closure(r.HandlerFunc) != closure(first.HandlerFunc) {
			return false
		}
	}
	return true
}

// closure tells two functions apart that one function made, such as auth(x) and
// auth(y). Their code is the same, and reflect shows only that.
func closure(f gin.HandlerFunc) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&f)) // #nosec G103 -- compared, never followed
}

func split(path string) []segment {
	var out []segment
	for part := range strings.SplitSeq(strings.TrimPrefix(path, "/"), "/") {
		var s segment
		for i := 0; i < len(part); i++ {
			switch c := part[i]; {
			case c == '\\' && strings.HasPrefix(part[i:], `\:`):
				i++
				s.text += ":"
				continue
			case c == ':':
				s.params = append(s.params, part[i+1:])
			case c == '*':
				s.below, s.name = true, part[i+1:]
			default:
				s.text += part[i : i+1]
				continue
			}
			break
		}
		out = append(out, s)
	}
	return out
}
