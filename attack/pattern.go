package attack

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/synt0x-lab/gohardenx/route"
)

// pattern is a parsed route pattern in the syntax of http.ServeMux.
type pattern struct {
	method string // empty: every method
	host   string
	path   string
	// fallback is what no other route serves. The path is then "/".
	fallback bool
}

// fallbackMark is what route.Fallback has after the path.
var fallbackMark = strings.TrimPrefix(route.Fallback, "/")

func parsePattern(s string) (pattern, error) {
	if rest, ok := strings.CutSuffix(s, fallbackMark); ok {
		p, err := parsePattern(rest)
		if err != nil || p.fallback || p.path != "/" {
			return pattern{}, fmt.Errorf("%q is not a route pattern", s)
		}
		p.fallback = true
		return p, nil
	}
	var p pattern
	rest := s
	if i := strings.IndexAny(s, " \t"); i >= 0 {
		p.method, rest = s[:i], strings.TrimLeft(s[i:], " \t")
	}
	i := strings.IndexByte(rest, '/')
	if i < 0 {
		return p, fmt.Errorf("%q is not a route pattern", s)
	}
	p.host, p.path = rest[:i], rest[i:]
	return p, nil
}

func (p pattern) String() string {
	s := p.host + p.path
	if p.fallback {
		s += fallbackMark
	}
	if p.method == "" {
		return s
	}
	return p.method + " " + s
}

func (p pattern) withMethod(m string) pattern { p.method = m; return p }

func (p pattern) writes() bool {
	return p.method != http.MethodGet && p.method != http.MethodHead && p.method != http.MethodOptions
}

// placeholders lists the names to fill, with Tail for a trailing slash.
func (p pattern) placeholders() []string {
	var out []string
	for _, seg := range strings.Split(p.path, "/") {
		if name, ok := placeholder(seg); ok && name != "$" {
			out = append(out, name)
		}
	}
	if strings.HasSuffix(p.path, "/") {
		out = append(out, Tail)
	}
	return out
}

func placeholder(seg string) (string, bool) {
	if len(seg) > 2 && seg[0] == '{' && seg[len(seg)-1] == '}' {
		return strings.TrimSuffix(seg[1:len(seg)-1], "..."), true
	}
	return "", false
}

// keyInText is a {key} in a header or query value. JSON such as {"a":1} is none.
var keyInText = regexp.MustCompile(`\{([^{}"]+)\}`)

func keysIn(texts map[string]string) []string {
	var out []string
	for _, name := range sortedKeys(texts) {
		for _, m := range keyInText.FindAllStringSubmatch(texts[name], -1) {
			if !slices.Contains(out, m[1]) {
				out = append(out, m[1])
			}
		}
	}
	return out
}

// fillText replaces the marker and every {key}, which must have a value.
func fillText(text string, values Params, marker string) string {
	return keyInText.ReplaceAllStringFunc(strings.ReplaceAll(text, Marker, marker), func(k string) string {
		return values[k[1:len(k)-1]]
	})
}

// fill returns the escaped path. Every placeholder must have a value.
func (p pattern) fill(values Params) string {
	segs := strings.Split(p.path, "/")
	for i, seg := range segs {
		name, ok := placeholder(seg)
		switch {
		case ok && name == "$":
			segs[i] = ""
		case ok && strings.HasSuffix(seg, "...}"):
			segs[i] = escapeTail(values[name])
		case ok:
			segs[i] = url.PathEscape(values[name])
		}
	}
	path := strings.Join(segs, "/")
	if strings.HasSuffix(p.path, "/") {
		path += escapeTail(values[Tail])
	}
	return path
}

func escapeTail(s string) string {
	parts := strings.Split(strings.TrimPrefix(s, "/"), "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	return strings.Join(parts, "/")
}
