package gobreakx

import (
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	version    = "0.1.6" // of gobreakx
	resultFile = "results/gobreakx-" + version + ".json"
)

var current = flag.Bool("current", false, "the stored result must be from this source code, as a release needs")

// Between releases, the source may be newer than the measurement.
func TestMeasuredSource(t *testing.T) {
	b, err := os.ReadFile(resultFile)
	if err != nil {
		t.Fatal(err)
	}
	var stored struct {
		Source string `json:"gohardenx_source_sha256"`
	}
	if err := json.Unmarshal(b, &stored); err != nil {
		t.Fatal(err)
	}
	switch now := sourceHash(t); {
	case now == stored.Source:
	case *current:
		t.Errorf("%s was measured with the source %s, and this is %s; measure again", resultFile, stored.Source, now)
	default:
		t.Logf("%s was measured with other source code", resultFile)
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
