// Package echoroute lists the routes of an Echo v5 instance as patterns for gohardenx.
//
//	routes, err := echoroute.Routes(app.Echo)
//	if err != nil {
//		t.Fatal(err)
//	}
//
// It depends on Echo alone. A scanner that reads go.sum may report golang.org/x/net or
// golang.org/x/text. This package does not compile them in.
//
//   - ":id" becomes "{id}". Each route keeps its own names, also where another method
//     of the same path uses a different one.
//   - Fixed text around a single parameter is dropped: "/v:id" becomes "/{id}".
//     attack.Object.New and Request.Params then give the whole segment, "v17". Without
//     the fixed text, the allowed actor is turned away, so the test fails. If another
//     route uses the same name for a whole segment, describe a second attack.Object
//     for this one.
//   - "/files/*" becomes "/files/", with the parameter attack.Tail for the rest.
//   - A path that ends in a slash is exact in Echo: "/notes/" becomes "/notes/{$}".
//   - A route of Any has no method.
//
// RouteNotFound handlers are left out, also those that Group.Use registers by itself.
// If the router answers HEAD for every GET by itself (RouterConfig.AutoHandleHEAD),
// Echo does not list that, and neither does Routes.
//
// The handler of echo.NewVirtualHostHandler is an instance without routes of its own, so
// the list is empty. Call Routes for the instance of each host.
//
// # Errors
//
// Routes that have no pattern of their own are an error, and the others are returned
// nevertheless. Do not drop the error: a route that is added later would disappear
// without a word. Its text is stable and sorted, so compare it with what you expect:
//
//	const known = "echoroute: no pattern of its own for\n  GET /assets*: a wildcard that is only a part of a segment"
//	if err == nil || err.Error() != known {
//		t.Fatal(err)
//	}
package echoroute

import (
	"errors"
	"strings"

	"github.com/labstack/echo/v5"
)

// Routes lists the routes of the instance.
func Routes(e *echo.Echo) ([]string, error) {
	if e == nil {
		return nil, errors.New("echoroute: no instance")
	}
	var out []found
	for _, r := range e.Router().Routes() {
		method := r.Method
		switch method {
		case echo.RouteNotFound:
			continue
		case echo.RouteAny:
			method = ""
		}
		path := "/" + strings.TrimPrefix(r.Path, "/")
		out = append(out, found{method, path, split(path)})
	}
	return translate("echoroute", out)
}

func split(path string) []segment {
	var out []segment
	for part := range strings.SplitSeq(path[1:], "/") {
		var s segment
		for i := 0; i < len(part); {
			switch {
			case strings.HasPrefix(part[i:], `\:`):
				s.text += ":"
				i += 2
			case part[i] == ':':
				name := part[i+1:]
				// Fixed text can follow after an escaped colon: "/:id\:cancel".
				if at := strings.Index(name, `\:`); at >= 0 && !strings.ContainsAny(strings.ReplaceAll(name, `\:`, ""), ":*") {
					name = name[:at]
				}
				s.params = append(s.params, name)
				i += 1 + len(name)
			case part[i] == '*':
				s.below = true
				if i+1 < len(part) { // Echo ignores it
					s.text += part[i+1:]
				}
				i = len(part)
			default:
				s.text += part[i : i+1]
				i++
			}
		}
		out = append(out, s)
	}
	return out
}
