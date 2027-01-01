package attack

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
)

// Prove checks that the attacks notice when a defence is missing.
//
// It first attacks the complete application, built with off == "", which must
// be green. It then builds the application once per name, without that one
// defence, and attacks it again. A defence counts as guarded only if an attack
// then succeeds. An inconclusive result, or an application that does not
// start, is a failure. A finding that an exception or the baseline accepts does not count.
// One about an answer, such as a missing header, counts only if a successful answer
// of the complete application had what is now missing.
//
// One broken route is enough. The attacked routes on which no loss was noticed are listed, and
// ProveRoutes asks for each route that a defence holds. If Spec.Trace is set, the report says more
// about a defence that is not guarded.
//
// Build may call t.Parallel. The applications are then built and attacked at the same time, so
// each needs its own data, such as a database and a log of its own.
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

	full := proveComplete(t, build, func(*report) []string { return nil })
	if full == nil {
		return
	}
	var mu sync.Mutex
	var noticed []string // routes
	races := raceProofs{full: full}
	t.Cleanup(func() { races.say(t) })
	// A build may call t.Parallel. Its part of the test then goes on after Prove has returned.
	t.Cleanup(func() {
		if rest := slices.DeleteFunc(slices.Clone(full.attacked), func(s string) bool { return slices.Contains(noticed, s) }); len(rest) > 0 {
			t.Logf("\nThe loss of no defence was noticed on these attacked routes. ProveRoutes can\nrequire it:\n  %s", strings.Join(rest, "\n  "))
		}
	})
	for _, d := range defences {
		t.Run("without "+d, func(t *testing.T) {
			r, trace := buildAndCheck(t, build, d, nil, full)
			if r == nil {
				return
			}
			mu.Lock()
			for _, f := range r.proving(full) {
				if f.id != secretInLog { // its route is only that of LoginCheck
					note(&noticed, f.route)
				}
			}
			mu.Unlock()
			races.add(r.proving(full))
			unproven := func(why string) {
				t.Helper()
				t.Errorf("\nUNPROVEN  %s: %s\n\n%s", d, why, r)
				summarize(t, wholeTest(t), r, r.briefWithout("UNPROVEN  "+shortLine(d, mostInName)+": "+why)...)
			}
			switch by := r.proofs(full); {
			case len(by) > 0:
				t.Logf("\nGUARDED  %s: without it, these are broken\n  %s", d, strings.Join(by, "\n  "))
			case slices.ContainsFunc(r.findings, func(f *finding) bool { return f.lacks() && !r.known(f) }):
				unproven(onlyAnswers)
			case slices.ContainsFunc(slices.Concat(r.findings, r.accepted), func(f *finding) bool { return f.verdict == broken && !f.coverage }):
				unproven(r.onlyAccepted())
			case r.count(inconclusive) > 0 || r.held == 0:
				unproven(notJudged)
			default:
				why := unguarded(trace, r.ranInAttacks().all())
				if names := r.ran[inRace].all(); len(names) > 0 && len(r.ranInAttacks().all()) == 0 {
					why = onlyRaced(names)
				}
				t.Errorf("\nUNGUARDED  %s: %s", d, why)
				summarize(t, wholeTest(t), r, "UNGUARDED  "+shortLine(d, mostInName)+": "+why)
			}
		})
	}
}

const (
	onlyAnswers = "no attack succeeded; only answers that are not about this defence lack something"
	notJudged   = "without it, no attack succeeded, but some could not be judged"
)

func (r *report) onlyAccepted() string {
	by := "an exception"
	if len(r.baseline.Accepted) > 0 {
		by = "an exception or the baseline"
	}
	return "attacks succeed only where " + by + " accepts them anyway, which says nothing about this defence"
}

// unguarded says what is known about a defence whose loss no attack noticed. It says nothing
// about other tests of the project.
func unguarded(trace *Trace, ran []string) string {
	const first = "the attacks do not succeed without it either\n"
	if len(ran) > 0 {
		return first + "  An attack reached the code in its place " + inParens(ran) + ", so the application uses it. This test would\n" +
			"  not notice its loss: no attack tries what it prevents, or a second check refuses the same request."
	}
	text := first + "  This test would not notice its loss. Possible reasons: no attack tries what it prevents,\n" +
		"  a second check refuses the same request, or the application does not use what was taken out."
	if trace != nil {
		text += "\n  Nothing reported itself to Spec.Trace. If the code in its place calls Ran, no attack reached it."
	}
	return text
}

// onlyRaced is what unguarded says if the code in place of a defence was reached by the requests at the
// same moment, and by no other attack.
func onlyRaced(names []string) string {
	return "the attacks do not succeed without it either\n" +
		"  Requests at the same moment reached the code in its place " + inParens(names) + ", but the limit held all the same.\n" +
		"  If there is little time between the check and the write, let that code wait there, for example 5 ms."
}

// raceProofs remembers on which routes the loss of a lock was noticed. Builds may run at the same time.
type raceProofs struct {
	full   *report
	mu     sync.Mutex
	routes []string
}

func (p *raceProofs) add(by []*finding) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, f := range by {
		if f.id == limitOverrun {
			note(&p.routes, f.route)
		}
	}
}

// say lists the limits that may hold for another reason than that the attack works.
func (p *raceProofs) say(t *testing.T) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if rest := slices.DeleteFunc(slices.Clone(p.full.raced), func(s string) bool { return slices.Contains(p.routes, s) }); len(rest) > 0 {
		t.Logf("\nThe limit in Races on these routes was not proven: take its lock out in %s. If\nthat is done and nothing was noticed, the time between the check and the write may be too short:\n  %s",
			t.Name(), strings.Join(rest, "\n  "))
	}
}

// proveComplete attacks the complete application. It returns nil, after failing the test, if
// that is not green, if it was not attacked to the end, or if wrong finds mistakes in the proofs.
func proveComplete(t *testing.T, build func(*testing.T, string) Spec, wrong func(*report) []string) *report {
	t.Helper()
	// Only the complete application is the real one. What is found in the others is no hole.
	file := openSarif(t)
	var full *report
	var trace *Trace
	complete := func(t *testing.T) {
		var r *report
		r, trace = buildAndCheck(t, build, "", nil, nil)
		full = r
		if r == nil {
			return
		}
		if !r.green() {
			const why = "UNPROVEN  the complete application is not green, so removing a defence would say nothing"
			t.Errorf("\n%s\n\n%s", why, r)
			summarize(t, wholeTest(t), r, slices.Concat([]string{why}, r.brief())...)
			return
		}
		if names := trace.names(); len(names) > 0 {
			why := "UNPROVEN  the complete application runs code that takes the place of a defence " + inParens(names) + ", so it is not complete"
			t.Error("\n" + why)
			summarize(t, wholeTest(t), r, why)
			return
		}
		if why := wrong(r); len(why) > 0 {
			t.Error("\nUNPROVEN  " + strings.Join(why, "\nUNPROVEN  "))
			var problems []string
			for _, s := range why {
				problems = append(problems, "UNPROVEN  "+shortLine(s, mostInText))
			}
			summarize(t, wholeTest(t), r, problems...)
			return
		}
		// What was left out, skipped or accepted must show here too: there may be no other test.
		t.Log("\n" + r.String())
	}
	// If the build calls t.Parallel, its test only goes on when the one around it has returned. So there
	// is one around it that is not this one, and t.Run waits for both.
	ok := t.Run("complete", func(t *testing.T) { t.Run("app", complete) })
	if saved := file.save(t, full, trace); saved != "" {
		t.Log("gohardenx: " + saved)
	}
	switch {
	case !ok:
		return nil
	case full == nil:
		const why = "UNPROVEN  the complete application was not attacked, so nothing is proven. Run the whole test"
		t.Errorf("\n%s:\ngo test -run '^%s$'", why, wholeTest(t))
		summarize(t, wholeTest(t), nil, why)
	}
	return full
}

// buildAndCheck returns no report, after failing the test, if the build panics. If
// the build or a function in the Spec ends the test itself, the reason is added on the way out: a
// test that was skipped would look like one that proved something. It attacks the routes
// in only, or all if that is nil. The baseline comes from full, the complete application, so
// that a build cannot forget it.
func buildAndCheck(t *testing.T, build func(*testing.T, string) Spec, off string, only map[string]bool, full *report) (*report, *Trace) {
	t.Helper()
	what := "the complete application"
	if off != "" {
		what = off
	}
	unproven := func(why string) {
		t.Helper()
		t.Errorf("\nUNPROVEN  %s: %s", what, why)
		summarize(t, wholeTest(t), nil, "UNPROVEN  "+shortLine(what, mostInName)+": "+why)
	}
	spec, ok := func() (spec Spec, ok bool) {
		defer func() {
			if ok {
				return
			}
			detail := "the build stopped the test"
			if v := recover(); v != nil {
				detail = fmt.Sprintf("the build panicked with a %T; its text is withheld, because it may hold secrets", v)
			}
			unproven("the application did not start (" + detail + ")")
		}()
		return build(t, off), true
	}()
	if !ok {
		return nil, nil
	}
	if t.Failed() {
		unproven("the build reported an error, so the attacks were not run")
		return nil, nil
	}
	done := false
	defer func() {
		if !done {
			unproven("the test was stopped or skipped before the attacks were done")
		}
	}()
	r := checkOnly(spec, only, full != nil && full.slowBody)
	done = true
	if full == nil {
		r.files(spec, t.Name())
	} else {
		r.baseline = full.baseline
	}
	return r, spec.Trace
}
