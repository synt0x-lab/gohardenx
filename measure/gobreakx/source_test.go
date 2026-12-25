package gobreakx

import (
	"crypto/sha256"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	version    = "0.1.7" // of gobreakx
	resultFile = "results/gobreakx-" + version + ".json"
)

var current = flag.Bool("current", false, "the stored result must be from this source code, as a release needs")

// lastResults are what a release publishes.
var lastResults = []string{newerFile, resultFile}

// A result that is neither the first nor the second one is the last.
func TestLastResults(t *testing.T) {
	files, err := filepath.Glob("results/gobreakx-" + version + "*.json")
	if err != nil {
		t.Fatal(err)
	}
	for i, f := range files {
		files[i] = filepath.ToSlash(f)
	}
	files = slices.DeleteFunc(files, func(f string) bool {
		return strings.HasSuffix(f, "-first.json") || strings.HasSuffix(f, "-second.json")
	})
	if slices.Sort(files); !slices.Equal(files, lastResults) {
		t.Errorf("the last results are %q, want %q", files, lastResults)
	}
}

// Between releases, the source may be newer than the measurement.
func TestMeasuredSource(t *testing.T) {
	for _, file := range lastResults {
		var stored struct {
			Source string `json:"gohardenx_source_sha256"`
		}
		read(t, file, &stored)
		switch now := sourceHash(t); {
		case *current && (strings.HasSuffix(file, "-first.json") || strings.HasSuffix(file, "-second.json")):
			t.Errorf("%s is an earlier measurement; a release needs the last one, without -first or -second in its name", file)
		case now == stored.Source:
		case *current:
			t.Errorf("%s was measured with the source %s, and this is %s; measure again", file, stored.Source, now)
		default:
			t.Logf("%s was measured with other source code", file)
		}
	}
}

func sourceHash(t *testing.T) string {
	t.Helper()
	h := sha256.New()
	for _, dir := range []string{"access", "attack"} {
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
