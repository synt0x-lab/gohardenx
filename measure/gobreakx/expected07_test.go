package gobreakx

import (
	"slices"
	"strings"
	"testing"
)

// v0.7 has no new attack. expected-0.7.json says what it changes in the older results, and this compares it with
// the stored reports. So it needs no Docker.
func TestExpectedOfV07(t *testing.T) {
	var expected struct {
		Attacks []struct {
			aim
			Actors []string `json:"actors"`
		} `json:"attacks"`
		Summary map[string]map[string]string `json:"summary"`
	}
	read(t, "expected-0.7.json", &expected)
	if absent(newestFile) {
		t.Skip(newestFile + ": not measured yet")
	}
	var stored newestMeasurement
	read(t, newestFile, &stored)
	if len(expected.Attacks) != 2 || len(expected.Summary) != 2 {
		t.Fatalf("the file has %d attacks and %d images", len(expected.Attacks), len(expected.Summary))
	}
	for image, bySpec := range expected.Summary {
		for spec, want := range bySpec {
			if got := stored.Summary[image][spec]; !strings.HasPrefix(got, want+", ") {
				t.Errorf("%s, %s: %q, want %q", image, spec, got, want)
			}
		}
	}
	for _, a := range expected.Attacks {
		for image, want := range a.Expect {
			text := strings.Join(stored.Reports[image][a.Spec], "\n")
			got, _ := a.judge(run{text: text}, false)
			if got != want {
				t.Errorf("%s in the %s image: %s, want %s", a.Attack, image, got, want)
			}
			if want != broke {
				continue
			}
			_, rest, _ := strings.Cut(text, "BROKEN  "+a.Attack+"  "+a.Routes[0]+": ")
			_, rest, _ = strings.Cut(rest, "\n  actors:   ")
			actors, _, _ := strings.Cut(rest, "\n")
			if !slices.Equal(strings.Split(actors, ", "), a.Actors) {
				t.Errorf("%s in the %s image: for %s, want %q", a.Attack, image, actors, a.Actors)
			}
		}
	}
}
