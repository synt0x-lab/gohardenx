package start

import (
	"context"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/gohardenx/attack"
	"github.com/synt0x-lab/gohardenx/examples/internal/sampletest"
	"github.com/synt0x-lab/gohardenx/guard"
)

// The README shows parts of files that compile and run, and output that is real.
func TestReadme(t *testing.T) {
	readme := read(t, "../../README.md")
	files, err := filepath.Glob("../*/*.go")
	if err != nil {
		t.Fatal(err)
	}
	var code strings.Builder
	for _, f := range files {
		if filepath.Base(f) != "readme_test.go" || filepath.Base(filepath.Dir(f)) == "start" {
			code.WriteString(trim(read(t, f)))
		}
	}
	out, _ := exec.Command(os.Args[0], "-test.run=^(TestFaulty|TestDefences)$", "-test.v", "-fixture").CombinedOutput() // #nosec G204
	real := map[string]string{"go": code.String(), "text": trim(string(out))}
	seen := map[string]int{}
	for i, part := range strings.Split(readme, "\n```") {
		kind, text, _ := strings.Cut(part, "\n")
		if i%2 == 0 || kind == "sh" {
			continue
		}
		seen[kind]++
		if text = strings.TrimSpace(trim(text)); text == "" || !strings.Contains(real[kind], text) {
			t.Errorf("no sample has this %q part of the README:\n%s", kind, text)
		}
	}
	if seen["go"] != 15 || seen["text"] != 2 {
		t.Errorf("the README has other parts than this test knows: %v", seen)
	}
	rec := httptest.NewRecorder()
	guarded(t, newApp()).ServeHTTP(rec, httptest.NewRequest("GET", "/account", nil))
	if policy := rec.Header().Get("Content-Security-Policy"); policy == "" || !strings.Contains(readme, "`"+policy+"`") {
		t.Errorf("the README does not have this policy: %q", policy)
	}
}

func TestFaulty(t *testing.T) {
	sampletest.Faulty(t)
	a := newApp()
	attack.Run(t, spec(a, attack.Without(t, guarded(t, a), nil, "owner")))
}

func accepted() attack.Exception {
	return attack.Exception{
		Route: "GET /notes/{id}", ID: "GHX-ACCESS-04", Actors: []string{"root"},
		Reason: "ticket 412: support reads notes until the new tool is ready", Until: "2027-01-31",
	}
}

func TestException(t *testing.T) {
	a := newApp()
	c := a.config()
	owns := c.Owns["note"]
	c.Owns["note"] = func(ctx context.Context, u guard.User, id map[string]string) (bool, error) {
		own, err := owns(ctx, u, id)
		return own || slices.Contains(u.Roles, "admin"), err
	}
	h, err := guard.WithRules(&a.mux, c)
	if err != nil {
		t.Fatal(err)
	}
	s := spec(a, h)
	s.Snapshot = "testdata/exception.json"
	e := accepted()
	e.Until = time.Now().AddDate(0, 0, 7).UTC().Format(time.DateOnly)
	write := e
	write.Route = "POST /notes/{id}"
	// A write may only show the note, or also change it, so the exception says which.
	write.Evidence = "the object was changed or gone when its owner read it back"
	s.Exceptions = []attack.Exception{e, write}
	attack.Run(t, s)
}

// Each adapter is in both tables, and each link leads to a file.
func TestTables(t *testing.T) {
	for _, page := range []string{"../../README.md", "../../docs/frameworks.md"} {
		text := read(t, page)
		dirs, err := filepath.Glob("../../adapters/*")
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range dirs {
			if !strings.Contains(text, "`adapters/"+filepath.Base(d)+"`") {
				t.Errorf("%s does not name %s", page, d)
			}
		}
	}
	pages, _ := filepath.Glob("../../*.md")
	for _, page := range append(pages, "../../docs/frameworks.md", "../../docs/files.md", "../../docs/attacks.md", "../../docs/threat-model.md", "../../measure/gobreakx/README.md") {
		for _, part := range strings.Split(read(t, page), "](")[1:] {
			link, _, _ := strings.Cut(part, ")")
			link, _, _ = strings.Cut(link, "#")
			if link == "" || strings.Contains(link, "://") {
				continue
			}
			if _, err := os.Stat(filepath.Join(filepath.Dir(page), link)); err != nil {
				t.Errorf("%s: %v", page, err)
			}
		}
	}
}

func read(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name) // #nosec G304
	if err != nil {
		t.Skipf("only in the repository: %v", err)
	}
	return string(b)
}

// trim drops the indentation of every line, which differs between a file and the page.
func trim(s string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimSpace(l)
	}
	return strings.Join(lines, "\n") + "\n"
}
