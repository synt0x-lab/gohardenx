package main

import (
	"archive/zip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	root, out := t.TempDir(), t.TempDir()
	write := func(name, text string) {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module example.test/m\n")
	write("LICENSE", "licence")
	write("m.go", "package m\n")
	write("adapters/a/go.mod", "module example.test/m/adapters/a\n")
	write("adapters/a/a.go", "package a\n")
	write("examples/e/go.mod", "module example.test/m/examples/e\n\nreplace example.test/m => ../..\n")
	write(".gitignore", "/private/\n")
	write("private/note.md", "not for others")
	if err := exec.Command("git", "init", "-q", root).Run(); err != nil { // #nosec G204
		t.Skip("no git")
	}
	if err := run(root, "v1.0.0", out); err != nil {
		t.Fatal(err)
	}
	for module, want := range map[string][]string{
		"example.test/m":            {".gitignore", "LICENSE", "go.mod", "m.go"},
		"example.test/m/adapters/a": {"LICENSE", "a.go", "go.mod"},
	} {
		z, err := zip.OpenReader(filepath.Join(out, module, "@v", "v1.0.0.zip"))
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, f := range z.File {
			got = append(got, strings.TrimPrefix(f.Name, module+"@v1.0.0/"))
		}
		_ = z.Close()
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s: got %q", module, got)
		}
	}
	if _, err := os.Stat(filepath.Join(out, "example.test/m/examples")); err == nil {
		t.Error("a sample was published")
	}

	write("adapters/a/go.mod", "module example.test/m/adapters/a\n\nreplace example.test/m => ../..\n")
	if err := run(root, "v1.0.0", out); err == nil || !strings.Contains(err.Error(), "adapters/a: a published module must not have a replace") {
		t.Errorf("got %v", err)
	}
}
