// Package tools has tests of the scripts in this folder.
package tools

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The tests of gohardenx start runs that are meant to fail. None of them may write to the summary
// of a GitHub Actions run, so the scripts take the variable away before they call go.
func TestScriptsKeepOutOfTheSummary(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	const fake = `#!/bin/sh
echo "$1 ${GITHUB_STEP_SUMMARY-unset}" >>"$CALLS"
if [ "$1" = env ]; then echo "$FAKE"; fi
`
	for name, args := range map[string][]string{"test.sh": {"."}, "try-modules.sh": nil} {
		dir := t.TempDir()
		calls := filepath.Join(dir, "calls")
		if err := os.WriteFile(filepath.Join(dir, "go"), []byte(fake), 0o700); err != nil { // #nosec G306 -- a program
			t.Fatal(err)
		}
		cmd := exec.Command(bash, append([]string{name}, args...)...) // #nosec G204
		cmd.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"), "CALLS="+calls, "FAKE="+dir,
			"TMPDIR="+dir, "GITHUB_ACTIONS=true", "GITHUB_STEP_SUMMARY="+filepath.Join(dir, "summary"))
		out, _ := cmd.CombinedOutput() // try-modules.sh fails at the end, because nothing was built
		b, err := os.ReadFile(calls)   // #nosec G304
		if err != nil {
			t.Fatalf("%s: %v\n%s", name, err, out)
		}
		text := string(b)
		if !strings.Contains(text, "test unset\n") || strings.Count(text, " unset\n") != strings.Count(text, "\n") {
			t.Errorf("%s called go with\n%s\n%s", name, text, out)
		}
	}
}

// A workflow either calls one of these scripts, or takes the variable away itself.
func TestWorkflowsKeepOutOfTheSummary(t *testing.T) {
	files, err := filepath.Glob("../.github/workflows/*.yml")
	if err != nil || len(files) < 3 {
		t.Fatalf("%d workflows, %v", len(files), err)
	}
	found := 0
	for _, f := range files {
		b, err := os.ReadFile(f) // #nosec G304
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			if !strings.Contains(line, "go test") {
				continue
			}
			found++
			if !strings.Contains(line, "env -u GITHUB_STEP_SUMMARY go test") {
				t.Errorf("%s:%d calls go test with the summary: %s", f, i+1, strings.TrimSpace(line))
			}
		}
	}
	if found == 0 {
		t.Error("no workflow calls go test; this test looks for the wrong text")
	}
}
