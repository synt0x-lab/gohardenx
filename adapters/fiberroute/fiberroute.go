// Package fiberroute lists the routes of a Fiber v3 app as patterns for gohardenx.
//
//	routes, err := fiberroute.Routes(app)
//	if err != nil {
//		t.Fatal(err)
//	}
//
// It depends on Fiber alone. Call it when every route is there: it prepares the app as
// Listen does, because the routes of mounted apps appear only then.
//
//   - ":id" and ":id<int>" become "{id}".
//   - "/notes/:id?" answers two addresses, so it becomes "/notes" and "/notes/{id}".
//   - Fixed text around a single parameter is dropped: "/v:id" becomes "/{id}".
//     attack.Object.New and Request.Params then give the whole segment, "v17". Without
//     the fixed text, the allowed actor is turned away, so the test fails. If another
//     route uses the same name for a whole segment, describe a second attack.Object
//     for this one.
//   - "/files/*" and "/files/+" become "/files/", with the parameter attack.Tail for the
//     rest. For "*", Fiber also answers "/files".
//   - Without StrictRouting, Fiber ignores a slash at the end: "/notes/" becomes "/notes".
//     With it, "/notes/" becomes "/notes/{$}".
//   - A route of All has no method.
//   - The HEAD that Fiber adds for every GET is not listed.
//   - The routes of a mounted app are listed with their whole path.
//
// # Use
//
// A handler for Use or Group is not a route, and Fiber does not tell whether it answers by
// itself.
//
//   - The static middleware is listed as "GET /static/", and handlers for net/http or
//     fasthttp as "/static/" for every method.
//   - The middleware of Fiber that is known to pass requests on is not mentioned. It may
//     refuse a request, as csrf and limiter do. Two of these answer an address of their own:
//     favicon only serves one picture, and redirect only sends the client to an address in
//     its settings, which is attacked if it is a route.
//   - All other middleware of Fiber is an error, also what a later version adds. Some
//     answers by itself: envvar, expvar, healthcheck, pprof, proxy and sse. And skip and
//     timeout do not show the handler inside them.
//   - A handler of your own or from another module is missing without an error if it answers
//     by itself. Register it with Get or All, or add its pattern by hand.
//
// # Errors
//
// Routes that have no pattern of their own are an error, and so are those of
// app.Domain, because the path alone does not tell which route answers. The others are
// returned nevertheless. Do not drop the error: a route that is added later would disappear
// without a word. Its text is stable and sorted, so compare it with what you expect:
//
//	const known = "fiberroute: no pattern of its own for\n  GET /:from-:to: several parameters in one segment"
//	if err == nil || err.Error() != known {
//		t.Fatal(err)
//	}
package fiberroute

import (
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"

	"github.com/gofiber/fiber/v3"
)

// A route of Fiber is there once for each method. This is all of them together.
type route struct {
	path    string
	use     bool
	domain  bool
	methods []string
	answers []string // what the handlers for Use are known to be
}

// Routes lists the routes of the app and of those mounted in it.
func Routes(app *fiber.App) (patterns []string, err error) {
	if app == nil {
		return nil, errors.New("fiberroute: no app")
	}
	app.Handler() // brings in the routes of mounted apps
	routes, err := collect(app)
	if err != nil {
		return nil, err
	}
	config := app.Config()
	var out []found
	var problems []string
	middleware := map[string]int{}
	for _, r := range routes {
		methods := r.methods
		if r.use || len(methods) >= 9 && len(methods) == len(config.RequestMethods) {
			methods = []string{""}
		}
		from := r.path
		if r.use {
			methods = nil
			for _, a := range r.answers {
				switch a {
				case "static":
					methods = append(methods, http.MethodGet)
				case "http":
					methods = append(methods, "")
				default:
					middleware[from+": the middleware "+a+" answers by itself or hides its handler"]++
				}
			}
			if r.domain { // Domain hides which handler it is
				methods = []string{""}
			}
			from += " (Use)"
		}
		for _, m := range methods {
			if r.domain {
				problems = append(problems, label(m, from)+": only for some hosts")
				continue
			}
			all, ok := split(r.path, config.StrictRouting, r.use)
			if !ok {
				problems = append(problems, label(m, from)+": an optional parameter before the end")
				continue
			}
			for _, segments := range all {
				out = append(out, found{m, from, segments})
			}
		}
	}
	for text, n := range middleware {
		if n > 1 { // else a second one would not change the error
			text += fmt.Sprintf(" (%d times)", n)
		}
		problems = append(problems, text)
	}
	slices.Sort(problems)
	return report("fiberroute", out, slices.Compact(problems))
}

// collect reads private fields, without changing anything. Fiber does not show which
// routes belong together or come from Use, Domain or the automatic HEAD.
func collect(app *fiber.App) (routes []*route, err error) {
	defer func() {
		if recover() != nil { // a field has another type or is gone
			err = errors.New("fiberroute: this version of Fiber is not supported")
		}
	}()
	type key struct {
		id   uint64
		path string
	}
	known := map[key]*route{}
	for _, stack := range app.Stack() {
		for _, r := range stack {
			v := reflect.ValueOf(r).Elem()
			if v.FieldByName("autoHead").Bool() {
				continue
			}
			k := key{v.FieldByName("id").Uint(), r.Path}
			if known[k] == nil {
				known[k] = &route{path: r.Path, use: v.FieldByName("use").Bool(), domain: v.FieldByName("hosts").Len() > 0}
				for _, h := range r.Handlers {
					if a := answers(h); a != "" {
						known[k].answers = append(known[k].answers, a)
					}
				}
				routes = append(routes, known[k])
			}
			known[k].methods = append(known[k].methods, r.Method)
		}
	}
	return routes, nil
}

// passing is the middleware of Fiber that passes requests on. Everything else is an error, so
// a new one cannot be overlooked. See the documentation for favicon and redirect.
var passing = []string{
	"adaptor", "basicauth", "cache", "compress", "cors", "csrf", "earlydata", "encryptcookie", "etag", "favicon",
	"helmet", "hostauthorization", "idempotency", "keyauth", "limiter", "logger", "paginate", "recover", "redirect",
	"requestid", "responsetime", "rewrite", "session",
}

// answers names a handler that answers by itself or may do so, if it comes with Fiber. The file is the
// same where the compiler has put the function into its caller, and the name is not.
func answers(h fiber.Handler) string {
	pc := reflect.ValueOf(h).Pointer()
	f := runtime.FuncForPC(pc)
	file, _ := f.FileLine(pc)
	_, file, ok := strings.Cut(filepath.ToSlash(file), "/gofiber/fiber/v3")
	if !ok {
		return ""
	}
	if i := strings.IndexByte(file, '/'); i >= 0 { // after the version
		file = file[i+1:]
	}
	if (file == "adapter.go" || file == "middleware/adaptor/adaptor.go") && strings.Contains(f.Name(), "HTTPHandler") {
		return "http"
	}
	if rest, ok := strings.CutPrefix(file, "middleware/"); ok {
		if name, _, _ := strings.Cut(rest, "/"); !slices.Contains(passing, name) {
			return name
		}
	}
	return ""
}

// split takes a path apart, as the parser of Fiber does. An optional parameter gives two
// paths. It is not ok if something follows that parameter.
func split(path string, strict, use bool) (paths [][]segment, ok bool) {
	if !strict || use {
		path = strings.TrimRight(path, "/")
	}
	path = "/" + strings.TrimPrefix(path, "/")
	var out []segment
	var s segment
	optional := false
	for i := 1; i < len(path); {
		c := path[i]
		switch {
		case c == '\\' && i+1 < len(path):
			s.text += path[i+1 : i+2]
			i += 2
		case c == '/':
			if optional {
				return nil, false
			}
			out, s = append(out, s), segment{}
			i++
		case (c == ':' || c == '+') && i+1 < len(path) && strings.IndexByte("*+:", path[i+1]) >= 0:
			s.text += string(c) // only the last of several signs begins a parameter
			i++
		case c == '*', c == '+':
			s.below = true
			i++
		case c == ':':
			end, name, isOptional := readName(path[i:])
			s.params = append(s.params, name)
			optional = optional || isOptional
			i += end
		default:
			s.text += string(c)
			i++
		}
	}
	out = append(out, s)
	if use {
		if len(out) == 1 && s.text == "" && len(s.params) == 0 && !s.below {
			return [][]segment{{{below: true}}}, true
		}
		if s.below {
			return [][]segment{out}, true
		}
		return [][]segment{append(out, segment{below: true})}, !optional
	}
	whole := !slices.ContainsFunc(out, func(s segment) bool { return s.below }) // else an error anyway
	if !optional || !whole || s.text != "" || len(s.params) != 1 {
		return [][]segment{out}, true
	}
	short := slices.Clone(out[:len(out)-1])
	if len(short) == 0 {
		short = []segment{{}}
	}
	return [][]segment{out, short}, true
}

// readName reads what begins with a colon, up to the end of its name and its constraints.
func readName(s string) (end int, name string, optional bool) {
	from, to := -1, -1 // of the constraints
	end = len(s)
	for i := 1; i < len(s); i++ {
		escaped := i > 1 && s[i-1] == '\\'
		switch {
		case from < 0 && s[i] == '<' && !escaped:
			from = i
			continue
		case from >= 0 && s[i] == '>' && !escaped:
			to = i
			continue
		}
		if strings.IndexByte(`/-.:\?`, s[i]) >= 0 && (from < 0) == (to < 0) {
			end = i
			break
		}
	}
	name = s[1:end]
	if from >= 0 && to >= 0 {
		name = s[1:from]
	}
	if end < len(s) && s[end] == '?' {
		return end + 1, name, true
	}
	return end, name, false
}
