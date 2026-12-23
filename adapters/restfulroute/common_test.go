package restfulroute

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// This file is the same in every adapter, apart from the name of the package.

// reach is what a route of the framework must turn into, and values for its
// parameters that reach it. The handler answers with the original route.
type reach struct {
	from, pattern string
	fill          map[string]string
	methods       []string // of a pattern without a method
}

var parameter = regexp.MustCompile(`\{[^{}]+\}`)

// check compares the patterns, and sends a request to each of them.
func check(t *testing.T, h http.Handler, got []string, err error, want []reach) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	var patterns []string
	for _, w := range want {
		patterns = append(patterns, w.pattern)
	}
	slices.Sort(patterns)
	if !slices.Equal(got, patterns) {
		t.Fatalf("got\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(patterns, "\n  "))
	}
	for _, w := range want {
		method, path, ok := strings.Cut(w.pattern, " ")
		methods := []string{method}
		if !ok {
			path, methods = method, w.methods
		}
		if len(methods) == 0 {
			t.Errorf("%s: no method to try", w.pattern)
		}
		path = parameter.ReplaceAllStringFunc(path, func(p string) string {
			name := strings.TrimSuffix(strings.Trim(p, "{}"), "...")
			if name == "$" {
				return ""
			}
			v, ok := w.fill[name]
			if !ok {
				t.Errorf("%s: no value for %s", w.pattern, name)
			}
			return v
		})
		if strings.HasSuffix(w.pattern, "/") {
			path += "a/b"
		}
		for _, m := range methods {
			if got := send(h, m, path); got != w.from {
				t.Errorf("%s %s, for %s: answered by %q, want %q", m, path, w.pattern, got, w.from)
			}
		}
	}
}

func send(h http.Handler, method, path string) string {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
	return rec.Body.String()
}

func answer(from string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, from) }
}

func wantError(t *testing.T, got []string, err error, patterns []string, text string) {
	t.Helper()
	if err == nil || err.Error() != text {
		t.Errorf("got the error\n%v\nwant\n%s", err, text)
	}
	if !slices.Equal(got, patterns) {
		t.Errorf("the other routes: got %q, want %q", got, patterns)
	}
}

// Users can call Routes anywhere, so it must bring in neither tests nor attacks.
func TestDependencies(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", ".").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range strings.Fields(string(out)) {
		if p == "testing" || strings.HasSuffix(p, "/gohardenx/attack") {
			t.Errorf("depends on %s", p)
		}
	}
}
