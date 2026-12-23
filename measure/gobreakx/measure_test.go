//go:build measure

package gobreakx

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/gohardenx/attack"
)

var write = flag.Bool("write", false, "store the result instead of comparing with the stored one")

// recorder keeps the report of attack.Run. A finding is a result here, not a failure.
type recorder struct {
	testing.TB
	text string
}

func (r *recorder) Helper()                      {}
func (r *recorder) Log(args ...any)              { r.text += fmt.Sprint(args...) }
func (r *recorder) Errorf(f string, args ...any) { r.text += fmt.Sprintf(f, args...) }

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
}

func TestMeasure(t *testing.T) {
	m := measurement{
		About:     "What gohardenx finds in gobreakx. The same authors wrote both, so this is a regression measurement and no independent evidence.",
		Date:      time.Now().UTC().Format(time.DateOnly),
		Gohardenx: "unreleased", Source: sourceHash(t), Gobreakx: version, Images: images, Database: mysqlImage, Go: runtime.Version(),
		Seconds: map[string]int{}, Summary: map[string]string{}, Counts: map[string]int{},
	}
	reports, texts, seconds := map[string][]finding{}, make([]string, 2), make([]int, 2)
	variants := []string{"vulnerable", "secure"}
	t.Run("images", func(t *testing.T) {
		for i, variant := range variants {
			t.Run(variant, func(t *testing.T) {
				t.Parallel()
				spec := newSpec(t, start(t, images[variant]), routesOf(t, variant))
				began, r := time.Now(), &recorder{TB: t}
				attack.Run(r, spec)
				texts[i], seconds[i] = strings.TrimSpace(r.text), int(time.Since(began).Seconds())
				t.Log("\n" + texts[i])
			})
		}
	})
	if t.Failed() {
		return
	}
	for i, variant := range variants {
		reports[variant] = readReport(texts[i])
		m.Seconds[variant] = seconds[i]
		m.Summary[variant], _, _ = strings.Cut(strings.TrimPrefix(texts[i], "gohardenx: "), "\n")
	}
	cases := expectations(t)
	m.Cases = judge(cases, reports["vulnerable"], reports["secure"])
	m.Secure = reports["secure"]
	m.Unexpected = unexpected(cases, reports["vulnerable"], reports["secure"])
	for _, o := range m.Cases {
		m.Counts[o.Outcome]++
		if o.Outcome != "out of scope" && !o.Trap {
			t.Logf("%-12s expected %-7s %-7s %v %s", o.ID, o.Expected+",", o.Outcome, o.Attacks, o.Signal)
		}
	}

	if *write {
		b, err := json.MarshalIndent(m, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(resultFile, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	b, err := os.ReadFile(resultFile)
	if err != nil {
		t.Fatal(err)
	}
	var stored measurement
	if err := json.Unmarshal(b, &stored); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(m.Cases, stored.Cases) || !reflect.DeepEqual(m.Secure, stored.Secure) || !reflect.DeepEqual(m.Unexpected, stored.Unexpected) {
		t.Errorf("the result is not the one in %s; look at the difference, then store it with -write", resultFile)
	}
}

// sourceHash names the state of gohardenx as long as it has no version.
