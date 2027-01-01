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
	for _, file := range []string{newestFile, ninthFile} {
		if absent(file) && !*write {
			t.Fatal(file + " is not there, and without -write the first result would be lost")
		}
	}
	m := measurement{
		About:     "What gohardenx finds in gobreakx. The same authors wrote both, so this is a regression measurement and no independent evidence.",
		Date:      time.Now().UTC().Format(time.DateOnly),
		Gohardenx: "unreleased", Source: sourceHash(t), Gobreakx: version, Images: images, Database: mysqlImage, Go: runtime.Version(),
		Seconds: map[string]int{}, Summary: map[string]string{}, Counts: map[string]int{},
	}
	variants, specs := []string{"vulnerable", "secure"}, []string{mainSpec, draftSpec, hostSpec, raceSpec, logSpec}
	var measured [2][5]struct { // by image and Spec
		run
		seconds int
	}
	var foreign [2]map[string]int // by image
	t.Run("images", func(t *testing.T) {
		for i, variant := range variants {
			t.Run(variant, func(t *testing.T) {
				t.Parallel()
				env := start(t, images[variant])
				main, drafts, hosts, races, log := newSpecs(t, env, routesOf(t, variant))
				for j, spec := range []attack.Spec{main, drafts, hosts, races, log} {
					if err := nothingAccepted(spec); err != nil {
						t.Fatal(err)
					}
					began, r := time.Now(), &recorder{TB: t}
					attack.Run(r, spec)
					m := &measured[i][j]
					m.spec, m.text, m.seconds = spec, strings.TrimSpace(r.text), int(time.Since(began).Seconds())
					t.Log(specs[j] + "\n" + m.text)
				}
				foreign[i] = env.answersToForeign() // only the Spec "hosts" sends such requests
			})
		}
	})
	if t.Failed() {
		return
	}
	runs, seconds, answers := map[string]map[string]run{}, map[string]map[string]int{}, map[string]map[string]int{}
	texts, ninthSeconds := map[string]map[string]string{}, map[string]map[string]int{}
	for i, variant := range variants {
		runs[variant], seconds[variant], answers[variant] = map[string]run{}, map[string]int{}, foreign[i]
		texts[variant], ninthSeconds[variant] = map[string]string{}, map[string]int{}
		for j, spec := range specs {
			if spec == raceSpec || spec == logSpec { // they have a result of their own
				texts[variant][spec], ninthSeconds[variant][spec] = measured[i][j].text, measured[i][j].seconds
				continue
			}
			runs[variant][spec], seconds[variant][spec] = measured[i][j].run, measured[i][j].seconds
		}
	}
	concludeNinth(t, m, texts, ninthSeconds, ninthFile, *write && absent(ninthFile)) // first, so that nothing below can lose it
	conclude(t, m, runs, seconds, answers, slices.Collect(maps.Keys(rules())), files{resultFile, newerFile, newestFile}, *write)
}
