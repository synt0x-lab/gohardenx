package sampletest

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// Folder is a copy of a sample without its tests, except for the call of WriteStarter in
// once_test.go. Nothing that happens in it changes the repository.
type Folder struct {
	t   *testing.T
	dir string
}

// Copy copies the sample in the working directory. The repository is two folders up.
func Copy(t *testing.T) *Folder {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	f := &Folder{t, t.TempDir()}
	names, _ := filepath.Glob("*")
	for _, name := range names {
		if strings.HasSuffix(name, ".go") && (!strings.HasSuffix(name, "_test.go") || name == "once_test.go") || name == "go.sum" {
			f.Write(name, readFile(t, name))
		}
	}
	mod, err := os.ReadFile("go.mod")
	if err != nil { // the sample is a part of the module of gohardenx
		wd, _ := os.Getwd()
		f.Write("go.mod", "module example.test/"+filepath.Base(wd)+"\n\ngo 1.26\n\n"+
			"require github.com/synt0x-lab/gohardenx v0.0.0\n\nreplace github.com/synt0x-lab/gohardenx => "+root+"\n")
		return f
	}
	f.Write("go.mod", strings.ReplaceAll(string(mod), "=> ../..", "=> "+root))
	return f
}

// Read returns a file of the copy.
func (f *Folder) Read(name string) string {
	f.t.Helper()
	return readFile(f.t, filepath.Join(f.dir, name))
}

// Write writes a file of the copy, and its folder if there is none.
func (f *Folder) Write(name, text string) {
	f.t.Helper()
	path := filepath.Join(f.dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		f.t.Fatal(err)
	}
}

// Replace changes a file of the copy. Each old text must be there once. It takes pairs.
func (f *Folder) Replace(name string, pairs ...string) {
	f.t.Helper()
	text := f.Read(name)
	for i := 0; i < len(pairs); i += 2 {
		if n := strings.Count(text, pairs[i]); n != 1 {
			f.t.Fatalf("%s has %q %d times", name, pairs[i], n)
		}
		text = strings.Replace(text, pairs[i], pairs[i+1], 1)
	}
	f.Write(name, text)
}

// Go runs the go command in the copy.
func (f *Folder) Go(args ...string) (out string, ok bool) {
	f.t.Helper()
	cmd := exec.Command("go", args...) // #nosec G204
	cmd.Dir = f.dir
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=-mod=mod", "GOPROXY=off")
	b, err := cmd.CombinedOutput()
	return string(b), err == nil
}

// Shell runs a line that a report asks for, as somebody would who copies it. The sample is
// not in CI there. Windows only has sh together with Git.
func (f *Folder) Shell(line string) (out string, ok bool) {
	f.t.Helper()
	if _, err := exec.LookPath("sh"); err != nil && runtime.GOOS == "windows" {
		f.t.Skip("the line is for a shell such as bash, and sh is not installed")
	}
	cmd := exec.Command("sh", "-c", line) // #nosec G204
	cmd.Dir = f.dir
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=-mod=mod", "GOPROXY=off", "CI=")
	b, err := cmd.CombinedOutput()
	return string(b), err == nil
}

// Start calls WriteStarter and returns the new file. It must compile and be formatted.
func (f *Folder) Start() string {
	f.t.Helper()
	out, ok := f.Go("test", "-tags=starter", "-run=^TestStarter$", ".")
	if ok || !strings.Contains(out, "gohardenx: wrote security_test.go. Remove this call of WriteStarter, and follow the TODOs in the file") {
		f.t.Fatalf("the starter was not written:\n%s", out)
	}
	if out, ok := f.Go("vet", "."); !ok {
		f.t.Fatalf("go vet: %s", out)
	}
	if out, err := exec.Command("gofmt", "-l", f.dir).CombinedOutput(); err != nil || len(bytes.TrimSpace(out)) > 0 { // #nosec G204
		f.t.Fatalf("gofmt: %v %s", err, out)
	}
	return f.Read("security_test.go")
}

// Fails runs the security test. It must run, fail, and print every text.
func (f *Folder) Fails(step string, want ...string) {
	f.t.Helper()
	out, ok := f.Go("test", "-count=1", "-v", "-run=^TestSecurity$", ".")
	if ok || !strings.Contains(out, "--- FAIL: TestSecurity") || strings.Contains(out, "SKIP") {
		f.t.Fatalf("%s: the test did not fail as a test:\n%s", step, out)
	}
	for _, s := range want {
		if !strings.Contains(out, s) {
			f.t.Errorf("%s: missing %q in\n%s", step, s, out)
		}
	}
}

// Passes runs the security test. It must run and be green. It returns the report.
func (f *Folder) Passes(step string) string {
	f.t.Helper()
	out, ok := f.Go("test", "-count=1", "-v", "-run=^TestSecurity$", ".")
	if !ok || !strings.Contains(out, "--- PASS: TestSecurity") {
		f.t.Fatalf("%s: the test is not green:\n%s", step, out)
	}
	return out
}

var fatal = regexp.MustCompile(`(?m)^\s*t\.Fatal\(.*\n`)

// WithoutFatal deletes the lines that stop the test, and nothing else.
func WithoutFatal(src string) string { return fatal.ReplaceAllString(src, "") }

// Uncomment removes the slashes from a sample in comments, from the line with first to the
// one with last.
func (f *Folder) Uncomment(name, first, last string) {
	f.t.Helper()
	before, rest, ok := strings.Cut(f.Read(name), first)
	middle, after, ok2 := strings.Cut(rest, last)
	if !ok || !ok2 {
		f.t.Fatalf("%s has no part from %q to %q", name, first, last)
	}
	f.Write(name, before+regexp.MustCompile(`(?m)^(\s*)// ?`).ReplaceAllString(first+middle+last, "$1")+after)
}

func readFile(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name) // #nosec G304
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Stored returns a file of the repository that a test compares with.
func Stored(t *testing.T, name string) string {
	t.Helper()
	return readFile(t, name)
}
