package attack

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// A build may call t.Parallel, and it may skip or stop the test. Neither may make Prove or ProveRoutes green
// without an attack. These run in a process of their own, as the other proofCases do.

// stopping returns a build that calls end where a defence is out (off), and where none is (full).
// The defence "owner" is really taken out if missing is set. Otherwise, its loss cannot be noticed.
func stopping(full, off func(*testing.T), missing bool) func(*testing.T, string) Spec {
	return func(t *testing.T, name string) Spec {
		if end := map[bool]func(*testing.T){true: full, false: off}[name == ""]; end != nil {
			end(t)
		}
		return building(func(a *proofApp, _ *Trace) {
			if missing {
				a.mayRead = everyone
			}
		}, false, nil)(t, name)
	}
}

// inLogin returns a build whose first actor calls end at the login.
func inLogin(end func(*testing.T), when string) func(*testing.T, string) Spec {
	return func(t *testing.T, name string) Spec {
		s := stopping(nil, nil, true)(t, name)
		if name == when {
			s.Actors[0].Login = func() (Auth, error) { end(t); return nil, nil }
		}
		return s
	}
}

func init() {
	parallel := func(t *testing.T) { t.Parallel() }
	skip := func(t *testing.T) { t.Skip("no database") }
	both := func(t *testing.T) { t.Parallel(); t.Skip("no database") }
	add := func(name string, build func(*testing.T, string) Spec, green bool, want, not []string) {
		proofCases["Prove, "+name] = proofRun{func(t *testing.T) { Prove(t, build, "owner") }, green, want, not}
		proofCases["ProveRoutes, "+name] = proofRun{func(t *testing.T) {
			ProveRoutes(t, build, withReasons(t, stopping(nil, nil, true), owner(readDoc))...)
		}, green, want, not}
	}
	for name, when := range map[string][2]func(*testing.T){
		"never parallel": {nil, nil}, "parallel without the defence": {nil, parallel}, "always parallel": {parallel, parallel},
	} {
		add(name, stopping(when[0], when[1], true), true, []string{"checks held", "\nGUARDED  owner:"}, []string{"UNGUARDED", "UNPROVEN"})
		add(name+", nothing is out", stopping(when[0], when[1], false), false, []string{"checks held", "UNGUARDED  owner:"}, []string{"\nGUARDED", "UNPROVEN"})
	}
	// Several at the same time write down what they noticed. The race detector sees in about two of three rounds
	// if nothing guards that.
	proofCases["Prove, many parallel"] = proofRun{func(t *testing.T) {
		for i := range 10 {
			t.Run(fmt.Sprintf("round %d", i), func(t *testing.T) {
				Prove(t, func(t *testing.T, off string) Spec {
					t.Parallel()
					if off != "" {
						off = "owner"
					}
					return building(func(a *proofApp, _ *Trace) { a.mayRead, a.mayWrite = everyone, everyone }, false, nil)(t, off)
				}, "one", "two", "three", "four", "five", "six", "seven", "eight")
			})
		}
	}, true, []string{"\nGUARDED  one:", "\nGUARDED  eight:"}, []string{"UNGUARDED", "UNPROVEN", "DATA RACE"}}
	const stopped, early = "the application did not start (the build stopped the test)", "the test was stopped or skipped before the attacks were done"
	for name, end := range map[string]func(*testing.T){"skipped": skip, "parallel and skipped": both} {
		add(name, stopping(end, nil, true), false, []string{"UNPROVEN  the complete application: " + stopped}, []string{"GUARDED"})
		add(name+" without the defence", stopping(nil, end, true), false, []string{"UNPROVEN  owner: " + stopped}, []string{"GUARDED"})
	}
	add("skipped in a login", inLogin(skip, ""), false, []string{"UNPROVEN  the complete application: " + early}, []string{"GUARDED"})
	add("skipped in a login without the defence", inLogin(skip, "owner"), false, []string{"UNPROVEN  owner: " + early}, []string{"GUARDED"})
}

// The lines about routes on which no loss was noticed come after the last part of the test, also if it is parallel.
func TestNoticedAfterParallelBuilds(t *testing.T) {
	const title = "The loss of no defence was noticed on these attacked routes. ProveRoutes can\nrequire it:\n"
	for _, name := range []string{"never parallel", "parallel without the defence", "always parallel"} {
		for suffix, want := range map[string]bool{"": false, ", nothing is out": true} {
			t.Run(name+suffix, func(t *testing.T) {
				t.Parallel()
				out, _ := exec.Command(os.Args[0], "-test.run=^TestProofCase$", "-test.v", "-proof-case=Prove, "+name+suffix).CombinedOutput() // #nosec G204
				_, list, found := strings.Cut(unindented(out), title)
				if !found || strings.Contains(list, readDoc+"\n") != want || !strings.Contains(list, adminNow+"\n") {
					t.Errorf("%s listed: want %v, got:\n%s", readDoc, want, out)
				}
			})
		}
	}
}

// A filter of go test can leave out the attack on the complete application. Then nothing is proven.
func TestProveInPart(t *testing.T) {
	for _, kind := range []string{"Prove", "ProveRoutes"} {
		for name, tt := range map[string]struct {
			args  []string
			green bool
		}{
			"only a defence": {[]string{"-test.run=^TestProofCase$/^without_owner$"}, false},
			"skipped":        {[]string{"-test.run=^TestProofCase$", "-test.skip=/^complete$"}, false},
			"only complete":  {[]string{"-test.run=^TestProofCase$/^complete$"}, true}, // a line in the report to update a file does this
			"whole":          {[]string{"-test.run=^TestProofCase$"}, true},
		} {
			t.Run(kind+", "+name, func(t *testing.T) {
				t.Parallel()
				file := emptyFile(t)
				cmd := exec.Command(os.Args[0], append(tt.args, "-test.v", "-proof-case="+kind+", never parallel")...) // #nosec G204
				cmd.Env = onGitHub(file)
				out, err := cmd.CombinedOutput()
				const why = "UNPROVEN  the complete application was not attacked, so nothing is proven. Run the whole test"
				if text := unindented(out); (err == nil) != tt.green || strings.Contains(text, why+":\ngo test -run '^TestProofCase$'\n") == tt.green {
					t.Errorf("green: %v, want %v:\n%s", err == nil, tt.green, out)
				}
				if strings.Contains(readText(t, file), why) == tt.green {
					t.Errorf("the summary is\n%s", readText(t, file))
				}
			})
		}
	}
}
