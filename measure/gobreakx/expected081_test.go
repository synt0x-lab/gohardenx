package gobreakx

import (
	"reflect"
	"testing"
)

// expected-0.8.1.json says that v0.8.1 finds the same as v0.8.0, down to the number of checks. TestExpectedOfV08 compares
// what was found. So this only compares the numbers.
func TestExpectedOfV081(t *testing.T) {
	var expected struct {
		Gobreakx string `json:"gobreakx"`
		Before   struct {
			Source string `json:"gohardenx_source_sha256"`
		} `json:"before"`
		Summary map[string]map[string]string `json:"summary"`
		Foreign map[string]map[string]int    `json:"answers_for_foreign_hosts"`
	}
	read(t, "expected-0.8.1.json", &expected)
	if expected.Gobreakx != version || len(expected.Before.Source) != 64 || len(expected.Summary) != 2 || len(expected.Foreign) != 2 {
		t.Fatalf("the file is not complete: %+v", expected)
	}
	if absent(newestFile) {
		t.Skip(newestFile + ": not measured yet")
	}
	var stored newestMeasurement
	read(t, newestFile, &stored)
	if stored.Source == expected.Before.Source {
		t.Log("not measured yet; these are the results of v0.8.0")
	}
	if !reflect.DeepEqual(stored.Summary, expected.Summary) || !reflect.DeepEqual(stored.Foreign, expected.Foreign) {
		t.Errorf("got %v and %v, want %v and %v", stored.Summary, stored.Foreign, expected.Summary, expected.Foreign)
	}
}
