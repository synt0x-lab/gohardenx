package attack

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// Prove checks that the attacks notice when a defence is missing.
//
// It first attacks the complete application, built with off == "", which must
// be green. It then builds the application once per name, without that one
// defence, and attacks it again. A defence counts as guarded only if an attack
// then succeeds. An inconclusive result, or an application that does not
// start, is a failure. A finding that an exception accepts does not count.
// One about an answer, such as a missing header, counts only if a successful answer
// of the complete application had what is now missing.
//
// Build must fail for a name that it does not know. Keep the code that removes
// a defence in a _test.go file, so that it is never part of the real program.
func Prove(t *testing.T, build func(t *testing.T, off string) Spec, defences ...string) {
	t.Helper()
	onlyInTests()
	if len(defences) == 0 {
		t.Error("gohardenx: Prove needs the name of at least one defence")
		return
	}
	seen := map[string]bool{}
	for _, d := range defences {
		if d == "" || seen[d] {
			t.Error("gohardenx: the names of defences must be unique and not empty")
			return
		}
		seen[d] = true
	}

	var full *report
	complete := t.Run("complete", func(t *testing.T) {
		r := buildAndCheck(t, build, "")
		full = r
		if r != nil && !r.green() {
			t.Errorf("\nUNPROVEN  the complete application is not green, so removing a defence would say nothing\n\n%s", r)
		}
	})
	if !complete {
		return
	}
	for _, d := range defences {
		t.Run("without "+d, func(t *testing.T) {
			r := buildAndCheck(t, build, d)
			if r == nil {
				return
			}
			switch by := r.proofs(full); {
			case len(by) > 0:
				t.Logf("\nGUARDED  %s: without it, these are broken\n  %s", d, strings.Join(by, "\n  "))
			case slices.ContainsFunc(r.findings, func(f *finding) bool { return f.perRoute && !r.known(f) }):
				t.Errorf("\nUNPROVEN  %s: no attack succeeded; only answers that are not about this defence lack something\n\n%s", d, r)
			case slices.ContainsFunc(slices.Concat(r.findings, r.accepted), func(f *finding) bool { return f.verdict == broken && !f.coverage }):
				t.Errorf("\nUNPROVEN  %s: attacks succeed only where an exception accepts them anyway, which says nothing about this defence\n\n%s", d, r)
			case r.count(inconclusive) > 0 || r.held == 0:
				t.Errorf("\nUNPROVEN  %s: without it, no attack succeeded, but some could not be judged\n\n%s", d, r)
			default:
				t.Errorf("\nUNGUARDED  %s: without it, no attack succeeded; no test would notice its loss", d)
			}
		})
	}
}

// buildAndCheck returns nil, after failing the test, if the build panics. If
// the build ends the test itself, the reason is added on the way out.
func buildAndCheck(t *testing.T, build func(*testing.T, string) Spec, off string) *report {
	t.Helper()
	spec, ok := func() (spec Spec, ok bool) {
		defer func() {
			if ok {
				return
			}
			what := "the complete application"
			if off != "" {
				what = off
			}
			detail := "the build stopped the test"
			if v := recover(); v != nil {
				detail = fmt.Sprintf("the build panicked with a %T; its text is withheld, because it may hold secrets", v)
			}
			t.Errorf("\nUNPROVEN  %s: the application did not start (%s)", what, detail)
		}()
		return build(t, off), true
	}()
	if !ok {
		return nil
	}
	if t.Failed() {
		what := "the complete application"
		if off != "" {
			what = off
		}
		t.Errorf("\nUNPROVEN  %s: the build reported an error, so the attacks were not run", what)
		return nil
	}
	return check(spec)
}
