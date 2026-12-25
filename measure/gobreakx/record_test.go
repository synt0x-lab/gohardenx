package gobreakx

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
)

type measurement struct {
	About     string            `json:"about"`
	Date      string            `json:"date"`
	Gohardenx string            `json:"gohardenx"`
	Source    string            `json:"gohardenx_source_sha256"`
	Gobreakx  string            `json:"gobreakx"`
	Images    map[string]string `json:"images"`
	Database  string            `json:"database"`
	Go        string            `json:"go"`
	Seconds   map[string]int    `json:"seconds"`
	Summary   map[string]string `json:"summary"`
	Counts    map[string]int    `json:"counts"`
	Cases     []outcome         `json:"cases"`
	// Secure lists everything that the secure image was reported for. Whether that is a
	// false alarm is for a person to say: see README.md.
	Secure     []finding `json:"secure_image"`
	Unexpected []finding `json:"vulnerable_image_without_a_case"`
	Beside     []beside  `json:"other_findings_on_routes_of_traps"`
}

// finish counts the outcomes, and stores the result or compares it with the stored one. A
// trap that was reported makes the test fail. The result is stored all the same, because a
// bad one must not disappear.
func (m *measurement) finish(t testing.TB, file string, write bool) {
	t.Helper()
	var sprung []string
	for _, o := range m.Cases {
		m.Counts[o.Outcome]++
		if o.Trap && o.Outcome == reported {
			sprung = append(sprung, fmt.Sprintf("%s by %s", o.ID, strings.Join(o.Attacks, ", ")))
		}
		if o.Outcome != "out of scope" {
			t.Logf("%-12s expected %-10s %-14s %v %s%s", o.ID, o.Expected+",", o.Outcome, o.Attacks, o.Signal, o.Why)
		}
	}
	if write {
		b, err := json.MarshalIndent(m, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	} else {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var stored measurement
		if err := json.Unmarshal(b, &stored); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(m.Cases, stored.Cases) || !reflect.DeepEqual(m.Secure, stored.Secure) ||
			!reflect.DeepEqual(m.Unexpected, stored.Unexpected) || !reflect.DeepEqual(m.Beside, stored.Beside) {
			t.Errorf("the result is not the one in %s; look at the difference, then store it with -write", file)
		}
	}
	if len(sprung) > 0 {
		t.Errorf("safe code was reported, which is a false alarm: %s", strings.Join(sprung, "; "))
	}
}
