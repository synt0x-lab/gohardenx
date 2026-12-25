//go:build measure

package gobreakx

import (
	"flag"
	"fmt"
	"maps"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/gohardenx/attack"
)

var write = flag.Bool("write", false, "store the result if its file is not there yet; one that is there is never replaced")

// recorder keeps the report of attack.Run. A finding is a result here, not a failure.
type recorder struct {
	testing.TB
	text string
}

func (r *recorder) Helper()                      {}
func (r *recorder) Log(args ...any)              { r.text += fmt.Sprint(args...) }
func (r *recorder) Errorf(f string, args ...any) { r.text += fmt.Sprintf(f, args...) }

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
				if err := nothingAccepted(spec); err != nil {
					t.Fatal(err)
				}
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
	expected := expectedNewer(t)
	fresh := map[string][]finding{}
	for _, variant := range variants {
		reports[variant], fresh[variant] = apart(expected, reports[variant])
	}
	cases, traps := expectations(t), trapsOf(t)
	m.Cases = judge(cases, traps, slices.Collect(maps.Keys(rules())), reports["vulnerable"], reports["secure"])
	m.Secure = reports["secure"]
	m.Unexpected = unexpected(cases, reports["vulnerable"], reports["secure"])
	for _, variant := range variants {
		m.Beside = append(m.Beside, besideTraps(traps, variant, reports[variant])...)
	}
	m.finish(t, resultFile, *write && absent(resultFile))
	known, _ := knownAttacks(t)
	n := newerMeasurement{
		About: "What the attacks that are new in v0.2 find in gobreakx, compared with expected-0.2.json. " + m.About,
		Date:  m.Date, Gohardenx: m.Gohardenx, Source: m.Source, Gobreakx: m.Gobreakx, Images: m.Images, Go: m.Go, Seconds: m.Seconds, Summary: m.Summary,
		Attacks: judgeNewer(expected, known, fresh["vulnerable"], fresh["secure"]), Secure: fresh["secure"],
	}
	n.finish(t, newerFile, *write && absent(newerFile), traps, fresh["vulnerable"])
}

// sourceHash names the state of gohardenx as long as it has no version.
