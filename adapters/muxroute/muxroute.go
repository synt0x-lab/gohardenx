// Package muxroute lists the routes of a gorilla/mux router as patterns for gohardenx.
//
//	routes, err := muxroute.Routes(app.Router)
//	if err != nil {
//		t.Fatal(err)
//	}
//
// It depends on gorilla/mux alone.
//
//   - "{id:[0-9]+}" becomes "{id}". If the expression can match a slash, as in
//     "/files/{path:.*}", it becomes "{path...}".
//   - Fixed text around a single parameter is dropped: "/{name}.json" becomes
//     "/{name}". attack.Object.New and Request.Params then give the whole segment,
//     "17.json". Without the ending, the allowed actor is turned away, so the test fails.
//     If another route uses the same name for a whole segment, describe a second
//     attack.Object for this one.
//   - PathPrefix("/static/") becomes "/static/", with the parameter attack.Tail for the
//     rest. PathPrefix("/static") becomes the same, but mux also serves "/staticfile" there.
//   - A path that ends in a slash is exact in mux: "/notes/" becomes "/notes/{$}". With
//     StrictSlash, mux redirects the other form to it.
//   - A route without Methods has no method. One with several is listed once for each.
//   - The routes of a Subrouter are listed, and so are those of a *mux.Router that is
//     the handler of a route. Any other handler of a PathPrefix is a prefix, and its inside
//     is not visible, such as a router behind http.StripPrefix. One rule then covers all of
//     it. Call Routes for the inner router too, and add its routes with the prefix.
//
// In mux, the first route that fits wins, whatever comes later. A route that is hidden by
// an earlier one is listed nevertheless. Its requests reach the earlier one, so an allowed
// actor is usually turned away, and the test fails.
//
// # Errors
//
// A route with a condition other than method and path is an error: Host, Schemes,
// Headers, Queries and MatcherFunc. The path alone does not tell which route answers. So is
// a route that can never answer, and one that has no pattern of its own. The others are
// returned nevertheless. Do not drop the error: a route that is added later would disappear
// without a word. Its text is stable and sorted, so compare it with what you expect:
//
//	const known = "muxroute: no pattern of its own for\n  GET /hook: depends on a header"
//	if err == nil || err.Error() != known {
//		t.Fatal(err)
//	}
//
// If every route is below one Host, build the router without it for the test.
package muxroute

import (
	"errors"
	"reflect"
	"regexp/syntax"
	"slices"
	"strings"

	"github.com/gorilla/mux"
)

// Routes lists the routes of the router and of those below it.
func Routes(r *mux.Router) ([]string, error) {
	if r == nil {
		return nil, errors.New("muxroute: no router")
	}
	var out []found
	var problems []string
	err := r.Walk(func(route *mux.Route, _ *mux.Router, above []*mux.Route) error {
		conditions, err := conditionsOf(route)
		if err != nil {
			return err
		}
		if conditions.hasRouter { // its routes come next
			return nil
		}
		for _, a := range above {
			// A Subrouter copies those that were there before it. A router that is a handler
			// has none of them.
			outer, err := conditionsOf(a)
			if err != nil {
				return err
			}
			conditions = conditions.below(outer)
		}
		routes, problem := conditions.translate(route)
		out = append(out, routes...)
		problems = append(problems, problem...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return report("muxroute", out, problems)
}

// conditions are what a request must meet. mux shows only some of them, and never those
// that have been replaced by a later one of the same kind.
type conditions struct {
	methods   [][]string
	paths     []path // each must fit
	others    []string
	hasRouter bool
	never     bool
}

type path struct {
	template string
	prefix   bool
}

var kinds = map[string]string{
	"schemeMatcher":      "the scheme",
	"headerMatcher":      "a header",
	"headerRegexMatcher": "a header",
	"MatcherFunc":        "a function",
}

// conditionsOf reads the private list of conditions, without changing anything. An unknown
// kind is an error of its own, so a later version of mux cannot add one in silence.
func conditionsOf(r *mux.Route) (c conditions, err error) {
	defer func() {
		if recover() != nil { // a field has another type or is gone
			err = errors.New("muxroute: this version of gorilla/mux is not supported")
		}
	}()
	v := reflect.ValueOf(r).Elem()
	c.never = v.FieldByName("buildOnly").Bool()
	list := v.FieldByName("matchers")
	for i := range list.Len() {
		m := list.Index(i).Elem()
		name := reflect.Indirect(m).Type().Name()
		switch other, known := kinds[name]; {
		case known:
			c.others = append(c.others, other)
		case name == "methodMatcher":
			var methods []string
			for j := range m.Len() {
				methods = append(methods, m.Index(j).String())
			}
			c.methods = append(c.methods, methods)
		case name == "Router":
			c.hasRouter = true
		case name == "routeRegexp":
			template := m.Elem().FieldByName("template").String()
			switch kind := m.Elem().FieldByName("regexpType").Int(); kind {
			case 0, 2:
				c.paths = append(c.paths, path{template, kind == 2})
			case 1:
				c.others = append(c.others, "the host")
			case 3:
				c.others = append(c.others, "the query")
			default:
				panic(kind)
			}
		default:
			panic(name)
		}
	}
	if _, ok := r.GetHandler().(*mux.Router); ok {
		c.hasRouter = true
	}
	return c, nil
}

// below adds the conditions of a route above this one.
func (c conditions) below(outer conditions) conditions {
	c.methods = slices.Concat(outer.methods, c.methods)
	c.paths = slices.Concat(outer.paths, c.paths)
	c.others = slices.Concat(outer.others, c.others)
	c.never = c.never || outer.never
	return c
}

func (c conditions) translate(r *mux.Route) (routes []found, problems []string) {
	if err := r.GetError(); err != nil {
		return nil, []string{"a route that never answers: " + strings.ReplaceAll(err.Error(), "\n", " ")}
	}
	if c.never { // only for building addresses
		return nil, nil
	}
	last := path{"/", true}
	if len(c.paths) > 0 {
		last = c.paths[len(c.paths)-1]
	}
	from := last.template
	switch {
	case last.prefix:
		from += "*"
	case from == "":
		from = "(empty)"
	}
	methods := []string{""}
	for i, m := range c.methods {
		if i == 0 {
			methods = slices.Clone(m)
			slices.Sort(methods)
			methods = slices.Compact(methods)
			continue
		}
		methods = slices.DeleteFunc(methods, func(s string) bool { return !slices.Contains(m, s) })
	}
	if len(methods) == 0 {
		return nil, []string{from + ": no method fits all of its conditions"}
	}
	problem := ""
	switch {
	case r.GetHandler() == nil:
		problem = "it has no handler"
	case !last.reachable(c.paths):
		problem = "its path does not fit the route above it"
	case len(c.others) > 0:
		slices.Sort(c.others)
		problem = "depends on " + strings.Join(slices.Compact(c.others), " and ")
	}
	for _, m := range methods {
		if problem != "" {
			problems = append(problems, label(m, from)+": "+problem)
			continue
		}
		routes = append(routes, found{m, from, split(last)})
	}
	return routes, problems
}

// reachable reports whether a request for p meets the other paths too.
func (p path) reachable(all []path) bool {
	if p.template == "" && !p.prefix {
		return false
	}
	for _, other := range all {
		if other.prefix && !strings.HasPrefix(p.template, other.template) || !other.prefix && other != p {
			return false
		}
	}
	return true
}

// split takes a path apart. An expression may hold slashes and braces.
func split(p path) []segment {
	var out []segment
	var s segment
	text := strings.TrimPrefix(p.template, "/")
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '/':
			out, s = append(out, s), segment{}
		case '{':
			start, depth := i+1, 1
			for depth > 0 && i+1 < len(text) {
				i++
				switch text[i] {
				case '{':
					depth++
				case '}':
					depth--
				}
			}
			name, expression, _ := strings.Cut(text[start:i], ":")
			if holdsSlash(expression) {
				s.below, s.name = true, name
			} else {
				s.params = append(s.params, name)
			}
		default:
			s.text += text[i : i+1]
		}
	}
	if !p.prefix || s.below {
		return append(out, s)
	}
	if s.text != "" || len(s.params) > 0 {
		out = append(out, s)
	}
	return append(out, segment{below: true})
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
