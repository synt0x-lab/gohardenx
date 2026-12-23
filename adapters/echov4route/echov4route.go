// Package echov4route lists the routes of an Echo v4 instance as patterns for gohardenx.
// For Echo v5, use echoroute.
//
//	routes, err := echov4route.Routes(app.Echo)
//	if err != nil {
//		t.Fatal(err)
//	}
//
// It depends on Echo alone.
//
//   - ":id" becomes "{id}". If two routes of one method differ only in the name, both are
//     listed, but Echo v4 serves the last one.
//   - Fixed text around a single parameter is dropped: "/v:id" becomes "/{id}".
//     attack.Object.New and Request.Params then give the whole segment, "v17". Without
//     the fixed text, the allowed actor is turned away, so the test fails. If another
//     route uses the same name for a whole segment, describe a second attack.Object
//     for this one.
//   - "/files/*" becomes "/files/", with the parameter attack.Tail for the rest.
//   - A path that ends in a slash is exact in Echo: "/notes/" becomes "/notes/{$}".
//   - A route of Any has no method. Echo v4 serves it for eleven methods only. If one of
//     them has another handler, it is listed too. Echo v4 shows only the name of the
//     function, so two handlers that one function made, such as echo.WrapHandler(a) and
//     echo.WrapHandler(b), look alike. The second one is then not listed by itself.
//   - Static is "GET /assets" and "GET /assets/". It does not answer HEAD, and no other
//     route of Echo v4 does so by itself.
//
// RouteNotFound handlers are left out, also those that Group.Use registers by itself.
// Routes that are added to e.Router() directly are missing, because Echo does not list
// them.
//
// # Hosts
//
// Each group of e.Host has a router of its own, which e.Routes does not list. Routes
// names all of its routes in the error. Attack each host by itself, with HostRoutes and
// Target.WithHost.
//
// # Errors
//
// Routes that have no pattern of their own are an error, and the others are returned
// nevertheless. Do not drop the error: a route that is added later would disappear
// without a word. Its text is stable and sorted, so compare it with what you expect:
//
//	const known = "echov4route: no pattern of its own for\n  GET /assets*: a wildcard that is only a part of a segment"
//	if err == nil || err.Error() != known {
//		t.Fatal(err)
//	}
package echov4route

import (
	"errors"
	"net/http"
	"strings"

	"github.com/labstack/echo/v4"
)

// anyMethods are those that Any registers.
var anyMethods = []string{
	http.MethodConnect, http.MethodDelete, http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodPatch,
	http.MethodPost, echo.PROPFIND, http.MethodPut, http.MethodTrace, echo.REPORT,
}

// Routes lists the routes of the instance that every host without a router of its own
// gets.
func Routes(e *echo.Echo) ([]string, error) {
	if e == nil {
		return nil, errors.New("echov4route: no instance")
	}
	var problems []string
	for host, router := range e.Routers() {
		for _, r := range list(router.Routes()) {
			problems = append(problems, label(r.method, r.path)+": only for the host "+host)
		}
	}
	return report("echov4route", list(e.Routes()), problems)
}

// HostRoutes lists the routes of e.Host(host).
func HostRoutes(e *echo.Echo, host string) ([]string, error) {
	if e == nil {
		return nil, errors.New("echov4route: no instance")
	}
	router := e.Routers()[host]
	if router == nil {
		return nil, errors.New("echov4route: no router for the host " + host)
	}
	return translate("echov4route", list(router.Routes()))
}

func list(routes []*echo.Route) []found {
	byPath := map[string]map[string]string{} // the name of the handler for each method
	for _, r := range routes {
		if r.Method == echo.RouteNotFound {
			continue
		}
		if byPath[r.Path] == nil {
			byPath[r.Path] = map[string]string{}
		}
		byPath[r.Path][r.Method] = r.Name
	}
	var out []found
	for path, methods := range byPath {
		if name, ok := isAny(methods); ok {
			out = append(out, found{"", path, split(path)})
			for _, m := range anyMethods {
				if methods[m] == name {
					delete(methods, m)
				}
			}
		}
		for m := range methods {
			out = append(out, found{m, path, split(path)})
		}
	}
	return out
}

// isAny returns the handler that most of the methods have, if all of them are there.
func isAny(methods map[string]string) (name string, ok bool) {
	count := map[string]int{}
	for _, m := range anyMethods {
		n, ok := methods[m]
		if !ok {
			return "", false
		}
		count[n]++
	}
	for n, c := range count {
		if c > len(anyMethods)/2 {
			return n, true
		}
	}
	return "", false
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
