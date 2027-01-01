package gobreakx

import (
	"crypto/sha256"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	version    = "0.1.8" // of gobreakx
	resultFile = "results/gobreakx-" + version + ".json"

	// The last results for the version before. What is not in them is new.
	olderVersion = "0.1.7"
	olderFile    = "results/gobreakx-" + olderVersion + ".json"
	olderNewer   = "results/gobreakx-" + olderVersion + "-v0.2.json"
	olderNewest  = "results/gobreakx-" + olderVersion + "-v0.3.json"
)

var current = flag.Bool("current", false, "the stored result must be from this source code, as a release needs")

// lastResults are what a release publishes.
var lastResults = []string{newerFile, newestFile, ninthFile, resultFile}

// earlier reports whether a file has a measurement that was not the last one.
func earlier(file string) bool {
	return strings.HasSuffix(file, "-first.json") || strings.HasSuffix(file, "-second.json")
}

// A result that is neither the first nor the second one is the last.
func TestLastResults(t *testing.T) {
	files, err := filepath.Glob("results/gobreakx-" + version + "*.json")
	if err != nil {
		t.Fatal(err)
	}
	for i, f := range files {
		files[i] = filepath.ToSlash(f)
	}
	files = slices.DeleteFunc(files, earlier)
	want := slices.DeleteFunc(slices.Clone(lastResults), earlier)
	if slices.Sort(files); !slices.Equal(files, want) {
		t.Errorf("the last results are %q, want %q", files, want)
	}
}

// Between releases, the source may be newer than the measurement.
func TestMeasuredSource(t *testing.T) {
	for _, file := range lastResults {
		if !*current && absent(file) {
			t.Logf("%s: not measured yet", file)
			continue
		}
		var stored struct {
			Source string `json:"gohardenx_source_sha256"`
		}
		read(t, file, &stored)
		switch now := sourceHash(t); {
		case *current && earlier(file):
			t.Errorf("%s is an earlier measurement; a release needs the last one, without -first or -second in its name", file)
		case now == stored.Source:
		case *current:
			t.Errorf("%s was measured with the source %s, and this is %s; measure again", file, stored.Source, now)
		default:
			t.Logf("%s was measured with other source code", file)
		}
	}
}

// sourceDirs have the code that attacks. Up to v0.5.0, internal/seam and route were missing here. So a result from
// then fits only the function of its own release: run TestMeasuredSource there.
var sourceDirs = []string{"access", "attack", "internal/seam", "route"}

// If the attacks begin to use another package of this module, its code belongs to the hash.
func TestSourceDirs(t *testing.T) {
	const module = "github.com/synt0x-lab/gohardenx/"
	out, err := exec.CommandContext(t.Context(), "go", "list", "-deps", module+"attack").Output()
	if err != nil {
		t.Fatal(err)
	}
	var used []string
	for path := range strings.Lines(string(out)) {
		if dir, ok := strings.CutPrefix(strings.TrimSpace(path), module); ok {
			used = append(used, dir)
		}
	}
	if slices.Sort(used); !slices.Equal(used, sourceDirs) {
		t.Errorf("the attacks use %q, and the hash has %q", used, sourceDirs)
	}
}

func sourceHash(t *testing.T) string {
	t.Helper()
	h := sha256.New()
	for _, dir := range sourceDirs {
		files, err := filepath.Glob("../../" + dir + "/*.go")
		if err != nil || len(files) == 0 {
			t.Fatal("no source", err)
		}
		for _, name := range slices.Sorted(slices.Values(files)) {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			b, err := os.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = fmt.Fprintf(h, "%s/%s %d\n%s", dir, filepath.Base(name), len(b), b)
		}
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}
