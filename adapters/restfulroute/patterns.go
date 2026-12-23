package restfulroute

import (
	"errors"
	"slices"
	"strings"
)

// This file is the same in every adapter, apart from the name of the package.

// A found route is one that the framework listed.
type found struct {
	method   string // empty: every method
	path     string // as the framework writes it
	segments []segment
}

// A segment is what stands between two slashes.
type segment struct {
	text   string   // fixed text
	params []string // names
	below  bool     // a wildcard for the rest of the path
	name   string   // of the wildcard, if it has one
}

func label(method, path string) string { return strings.TrimSpace(method + " " + path) }

// pattern writes the path in the syntax of http.ServeMux, or tells why it cannot.
func pattern(segments []segment) (path, problem string) {
	var b strings.Builder
	var names []string
	use := func(name string) bool {
		if name == "" || name == "$" || strings.HasSuffix(name, "...") || strings.ContainsAny(name, "{} \t") || slices.Contains(names, name) {
			return false
		}
		names = append(names, name)
		return true
	}
	const badName = "the name of a parameter is missing, not allowed or used twice"
	for i, s := range segments {
		b.WriteByte('/')
		last := i == len(segments)-1
		switch {
		case s.below && !last:
			return "", "text after the wildcard"
		case s.below && (s.text != "" || len(s.params) > 0):
			return "", "a wildcard that is only a part of a segment"
		case s.below && s.name == "": // the slash is enough
		case s.below:
			if !use(s.name) {
				return "", badName
			}
			b.WriteString("{" + s.name + "...}")
		case len(s.params) > 1:
			return "", "several parameters in one segment"
		case len(s.params) == 1:
			if !use(s.params[0]) {
				return "", badName
			}
			b.WriteString("{" + s.params[0] + "}")
		case s.text != "":
			if strings.ContainsAny(s.text, "{} \t") {
				return "", "a brace or a space in the path"
			}
			b.WriteString(s.text)
		case last: // a slash at the end is exact here, but not in http.ServeMux
			b.WriteString("{$}")
		default:
			return "", "an empty segment"
		}
	}
	return b.String(), ""
}

// translate returns the sorted patterns, and an error with a stable text that names
// every route which has none of its own.
func translate(adapter string, routes []found) ([]string, error) {
	sources := map[string][]string{}
	var out, problems []string
	for _, r := range routes {
		from := label(r.method, r.path)
		path, problem := pattern(r.segments)
		if problem != "" {
			problems = append(problems, from+": "+problem)
			continue
		}
		p := label(r.method, path)
		if !slices.Contains(sources[p], from) {
			sources[p] = append(sources[p], from)
		}
	}
	for p, from := range sources {
		out = append(out, p)
		if len(from) > 1 {
			slices.Sort(from)
			problems = append(problems, strings.Join(from, ", ")+": all of them become "+p)
		}
	}
	slices.Sort(out)
	if len(problems) == 0 {
		return out, nil
	}
	slices.Sort(problems)
	return out, errors.New(adapter + ": no pattern of its own for\n  " + strings.Join(slices.Compact(problems), "\n  "))
}
