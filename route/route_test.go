package route_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/synt0x-lab/gohardenx/route"
)

func TestMux(t *testing.T) {
	var m route.Mux
	ok := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }
	want := []string{"GET /notes/{id}", "/export", "/files/"}
	for _, p := range want {
		m.HandleFunc(p, ok)
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Error("a duplicate pattern must panic")
			}
		}()
		m.HandleFunc("/export", ok)
	}()
	if got := m.Routes(); !slices.Equal(got, want) {
		t.Errorf("Routes() = %q, want %q", got, want)
	}
	for path, status := range map[string]int{"/export": 204, "/files/a/b": 204, "/other": 404} {
		rec := httptest.NewRecorder()
		m.ServeHTTP(rec, httptest.NewRequest("POST", path, nil))
		if rec.Code != status {
			t.Errorf("POST %s = %d, want %d", path, rec.Code, status)
		}
	}
}

// Production code imports these packages, so they must not pull in testing.
func TestNoTestingDependency(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", ".", "../access").Output()
	if err != nil {
		t.Skipf("go list is not available: %v", err)
	}
	if slices.Contains(strings.Fields(string(out)), "testing") {
		t.Error("route or access depends on the testing package")
	}
}

// The adapters and samples have modules of their own, so that nobody has to
// download a framework for the core.
func TestCoreHasNoDependencies(t *testing.T) {
	out, err := exec.Command("go", "list", "-m", "all").CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got := strings.TrimSpace(string(out)); got != "github.com/synt0x-lab/gohardenx" {
		t.Errorf("the core depends on other modules:\n%s", got)
	}
}

// An adapter depends on nothing but its framework, so each has a copy of these files.
func TestAdaptersAreAlike(t *testing.T) {
	for _, file := range []string{"patterns.go", "common_test.go", "problems.go"} {
		paths, err := filepath.Glob("../adapters/*/" + file)
		if err != nil || len(paths) == 0 {
			t.Skip("the adapters are not here") // as in a downloaded module
		}
		var first string
		for _, p := range paths {
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			_, body, _ := strings.Cut(string(b), "\n")
			if first == "" {
				first = body
			}
			if body != first {
				t.Errorf("%s differs from %s", p, paths[0])
			}
		}
	}
}
