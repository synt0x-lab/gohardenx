package gobreakx

import (
	"flag"
	"os"
	"slices"
	"strings"
	"testing"
)

var (
	vulnerableSource = flag.String("vulnerable-source", "", "unpacked gobreakx-<version>-vulnerable-src.tar.gz")
	secureSource     = flag.String("secure-source", "", "unpacked gobreakx-<version>-secure-src.tar.gz")
	updateRoutes     = flag.Bool("update-routes", false, "write the lists of routes anew")
)

func routesOf(t *testing.T, variant string) []string {
	t.Helper()
	b, err := os.ReadFile("routes-" + variant + ".txt")
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

// The lists are those of the released source. Without the source, only their difference
// is checked.
func TestRoutes(t *testing.T) {
	for variant, source := range map[string]string{"vulnerable": *vulnerableSource, "secure": *secureSource} {
		if source == "" {
			continue
		}
		got, err := readRoutes(source)
		if err != nil {
			t.Fatal(err)
		}
		if *updateRoutes {
			if err := os.WriteFile("routes-"+variant+".txt", []byte(strings.Join(got, "\n")+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if want := routesOf(t, variant); !slices.Equal(got, want) {
			t.Errorf("%s: the list does not fit the source", variant)
		}
	}
	var more []string
	secure := routesOf(t, "secure")
	for _, r := range routesOf(t, "vulnerable") {
		if !slices.Contains(secure, r) {
			more = append(more, r)
		}
	}
	if !slices.Equal(more, []string{"/debug/"}) || len(secure) < 50 {
		t.Errorf("%d routes, only in the vulnerable list: %v", len(secure), more)
	}
}
