// Package restfulroute lists the routes of a go-restful container as patterns for
// gohardenx.
//
//	routes, err := restfulroute.Routes(app.Container)
//	if err != nil {
//		t.Fatal(err)
//	}
//
// It depends on go-restful alone.
//
//   - The path of a route is the root path of its WebService and its own path.
//   - "{id:[0-9]+}" becomes "{id}". "/files/{path:*}" becomes "/files/{path...}", and so
//     does an expression at the end that can match more than one segment.
//   - Fixed text after a parameter is dropped: "/{id}:cancel" becomes "/{id}".
//     attack.Object.New and Request.Params then give the whole segment, "17:cancel".
//     Without the ending, the allowed actor is turned away, so the test fails. If another
//     route uses the same name for a whole segment, describe a second attack.Object for
//     this one.
//   - go-restful ignores a slash at the end. "/notes/" becomes "/notes".
//
// Each container has routes of its own. An application with several of them, or one that
// uses restful.DefaultContainer, needs a call for each. What Container.Handle and
// Container.ServeMux register is not listed, because it belongs to no WebService. Add those
// patterns by hand. Filters that answer by themselves, such as OPTIONSFilter, are no routes.
//
// Consumes and Produces only choose between routes. The request needs a fitting
// Content-Type, which attack.JSON and attack.Form set, or Accept in Request.Header.
//
// # Errors
//
// Routes that have no pattern of their own are an error, and the others are returned
// nevertheless. Two routes with the same method and path are one as well, also if Consumes,
// Produces or If tells them apart, because one rule and one Request cannot reach both. Do
// not drop the error: a route that is added later would disappear without a word. Its text
// is stable and sorted, so compare it with what you expect:
//
//	const known = "restfulroute: no pattern of its own for\n  ..."
//	if err == nil || err.Error() != known {
//		t.Fatal(err)
//	}
//
// Then run the test once more for the second route, with another Request.
package restfulroute

import (
	"errors"
	"fmt"
	"reflect"
	"regexp/syntax"
	"slices"
	"strings"

	"github.com/emicklei/go-restful/v3"
)

// Routes lists the routes of every WebService in the container.
func Routes(c *restful.Container) ([]string, error) {
	if c == nil {
		return nil, errors.New("restfulroute: no container")
	}
	// The curly router looks at one segment at a time, the other one at the whole path.
	// An unknown router counts as the latter.
	router := reflect.ValueOf(c).Elem().FieldByName("router")
	bySegment := router.IsValid() && router.Kind() == reflect.Interface && router.Elem().IsValid() && router.Elem().Type() == reflect.TypeFor[restful.CurlyRouter]()

	seen := map[string]int{}
	var out []found
	for _, ws := range c.RegisteredWebServices() {
		for _, r := range ws.Routes() {
			path := "/" + strings.Trim(r.Path, "/")
			from := path
			if len(r.Consumes) > 0 {
				from += " (consumes " + strings.Join(r.Consumes, ", ") + ")"
			}
			if len(r.Produces) > 0 {
				from += " (produces " + strings.Join(r.Produces, ", ") + ")"
			}
			if len(r.If) > 0 {
				from += " (with a condition)"
			}
			// Conditions are functions, so two routes can look alike.
			seen[r.Method+from]++
			if n := seen[r.Method+from]; n > 1 {
				from += fmt.Sprintf(" (number %d)", n)
			}
			out = append(out, found{r.Method, from, split(path, bySegment)})
		}
	}
	return translate("restfulroute", out)
}

func split(path string, bySegment bool) []segment {
	parts := strings.Split(path[1:], "/")
	var out []segment
	for i, part := range parts {
		inner, isParam := strings.CutPrefix(part, "{")
		end := closing(inner)
		if !isParam || end < 0 || strings.Contains(inner[end+1:], "{") {
			// go-restful takes a parameter only at the beginning. Another brace is an error.
			out = append(out, segment{text: part})
			continue
		}
		name, expression, _ := strings.Cut(inner[:end], ":")
		name, expression = strings.TrimSpace(name), strings.TrimSpace(expression)
		s := segment{text: inner[end+1:]}
		last := i == len(parts)-1
		// The curly router lets more segments follow after any "*}" at the end.
		if expression == "*" || last && strings.HasSuffix(part, "*}") || !bySegment && holdsSlash(expression) {
			s.below, s.name = true, name
		} else {
			s.params = []string{name}
		}
		out = append(out, s)
	}
	return out
}

// closing returns the place of the brace that closes the parameter.
func closing(s string) int {
	depth := 1
	for i := range len(s) {
		switch s[i] {
		case '{':
			depth++
		case '}':
			if depth--; depth == 0 {
				return i
			}
		}
	}
	return -1
}

// holdsSlash reports whether text that matches the expression can contain a slash.
func holdsSlash(expression string) bool {
	re, err := syntax.Parse(expression, syntax.Perl)
	if err != nil {
		return true
	}
	var walk func(*syntax.Regexp) bool
	walk = func(re *syntax.Regexp) bool {
		switch re.Op {
		case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
			return true
		case syntax.OpLiteral:
			return slices.Contains(re.Rune, '/')
		case syntax.OpCharClass:
			for i := 0; i < len(re.Rune); i += 2 {
				if re.Rune[i] <= '/' && '/' <= re.Rune[i+1] {
					return true
				}
			}
		}
		return slices.ContainsFunc(re.Sub, walk)
	}
	return walk(re)
}
