// Package sampletest helps the tests of the samples.
package sampletest

import (
	"errors"
	"flag"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"strings"
	"testing"
)

var fixture = flag.Bool("fixture", false, "run the tests that are meant to fail")

// Faulty skips a test that is meant to fail, unless Red runs it.
func Faulty(t *testing.T) {
	t.Helper()
	if !*fixture {
		t.Skip("meant to fail; run with -fixture")
	}
}

// Red runs one test in a child process. It must fail and print every text.
func Red(t *testing.T, name string, want ...string) {
	t.Helper()
	out, err := exec.Command(os.Args[0], "-test.run=^"+name+"$", "-test.v", "-fixture").CombinedOutput() // #nosec G204
	var exit *exec.ExitError
	if !errors.As(err, &exit) || !strings.Contains(string(out), "--- FAIL: "+name) {
		t.Fatalf("%s did not fail as a test: %v\n%s", name, err, out)
	}
	for _, s := range want {
		if !strings.Contains(string(out), s) {
			t.Errorf("%s: missing %q in\n%s", name, s, out)
		}
	}
}

// Wiring logs how many lines the named functions of a file take, without empty lines
// and comments. Those are what an application needs to be attacked.
func Wiring(t *testing.T, file string, functions ...string) {
	t.Helper()
	src, err := os.ReadFile(file) // #nosec G304
	if err != nil {
		t.Fatal(err)
	}
	set := token.NewFileSet()
	parsed, err := parser.ParseFile(set, file, src, 0)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(src), "\n")
	total, seen := 0, 0
	for _, d := range parsed.Decls {
		f, ok := d.(*ast.FuncDecl)
		if !ok {
			continue
		}
		for _, name := range functions {
			if f.Name.Name != name {
				continue
			}
			seen++
			for _, l := range lines[set.Position(f.Pos()).Line-1 : set.Position(f.End()).Line] {
				if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "//") {
					total++
				}
			}
		}
	}
	if seen != len(functions) {
		t.Fatalf("%s has %d of the functions %q", file, seen, functions)
	}
	t.Logf("wiring: %d lines", total)
}
