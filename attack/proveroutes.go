package attack

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Proof says where the loss of one defence must be noticed. Use keyed literals: more fields
// may be added.
type Proof struct {
	// Defence is the name that build gets in off.
	Defence string
	// Routes are the routes that this defence holds, as in Spec.Rules. Without the defence,
	// an attack on each of them must succeed.
	Routes []string
	// Runs names code that build put in place of the defence. On each of the routes, a request
	// of an attack must reach all of it. The code reports itself with Trace.Ran, so Spec.Trace
	// is needed. Leave it empty where a defence is taken out by other data and not by other
	// code. The report then says that this was not checked. If an attack reaches such code all the
	// same, the result is UNPROVEN, and the report says what to add here.
	Runs []string
	// Unproven says why no defence is taken out for Routes, for example because the page is
	// public. Such a Proof has no Defence and no Runs. The report shows the reason.
	Unproven string
}

// ProveRoutes checks that the attacks notice a missing defence on each route that it holds.
//
// Like Prove, it first attacks the complete application, which must be green. It then builds
// the application once for each defence, without it, and attacks only the routes that the
// proofs name for it. An attack must succeed on every one of them. Prove is content with one.
//
// Each route that is attacked needs a Proof. Where there is no defence to take out, or no way to
// do it, say why in Unproven. Otherwise the test fails.
//
//	attack.ProveRoutes(t, build,
//		attack.Proof{Defence: "owner-check", Routes: []string{"GET /notes/{id}", "POST /notes/{id}"}, Runs: []string{"ownsNote"}},
//		attack.Proof{Defence: "admin-only", Routes: []string{"GET /admin/users"}},
//		attack.Proof{Unproven: "public page, no defence to take out", Routes: []string{"GET /{$}"}},
//	)
//
// Proofs with the same Defence share one build, which may call t.Parallel, as with Prove. The time
// limits of attack.Server are for Prove: they belong to the server and not to a route, so ProveRoutes
// tries no slow clients. In the same way, it looks at Spec.Log only for the complete application, and a
// defence that keeps secrets out of the log belongs in Prove.
func ProveRoutes(t *testing.T, build func(t *testing.T, off string) Spec, proofs ...Proof) {
	t.Helper()
	onlyInTests()
	defences, wanted, wrong := byDefence(proofs)
	reasons := map[string]string{} // by route
	if wrong == "" {
		reasons, wrong = withoutProof(proofs, wanted)
	}
	if wrong != "" {
		t.Error("gohardenx: " + wrong)
		return
	}
	full := proveComplete(t, build, func(r *report) []string {
		var out []string
		for _, d := range defences {
			for _, w := range wanted[d] {
				if !slices.Contains(r.attacked, w.route) {
					out = append(out, d+" names "+w.route+", which "+r.whyNotAttacked(w.route))
				}
			}
		}
		for _, route := range slices.Sorted(maps.Keys(reasons)) {
			if !slices.Contains(r.attacked, route) {
				out = append(out, "a Proof with Unproven names "+route+", which "+r.whyNotAttacked(route))
			}
		}
		return out
	})
	if full == nil {
		return
	}
	var unproven, unchecked, explained []string
	for _, route := range full.attacked {
		if why := reasons[route]; why != "" {
			explained = append(explained, route+": "+oneLine(why))
		} else if !slices.ContainsFunc(defences, func(d string) bool {
			return slices.ContainsFunc(wanted[d], func(w wantedLoss) bool { return w.route == route })
		}) {
			unproven = append(unproven, route)
		}
	}
	races := raceProofs{full: full}
	t.Cleanup(func() { races.say(t) })
	for _, d := range defences {
		for _, w := range wanted[d] {
			if len(w.runs) == 0 {
				unchecked = append(unchecked, d+" on "+w.route)
			}
		}
		t.Run("without "+d, func(t *testing.T) { proveLoss(t, build, full, d, wanted[d], &races) })
	}
	if len(unchecked) > 0 {
		t.Logf("\nNot checked whether an attack reached the code in place of the defence, because Runs is empty:\n  %s", strings.Join(unchecked, "\n  "))
	}
	if len(explained) > 0 {
		t.Logf("\nAttacked, but not proven, as Unproven says:\n  %s", strings.Join(explained, "\n  "))
	}
	if len(unproven) > 0 {
		t.Errorf("\nUNPROVEN  %s attacked, but no Proof names %s. Prove that the\nattacks notice a missing defence there, or say why not:\n\n"+
			"\tattack.Proof{Unproven: \"\", Routes: []string{\n\t\t%s,\n\t}},\n", counted(len(unproven)), them(len(unproven)), strings.Join(quoted(unproven), ",\n\t\t"))
		summarize(t, wholeTest(t), nil, "UNPROVEN  "+counted(len(unproven))+" attacked, but no Proof names "+them(len(unproven))+
			"\n\n    "+strings.Join(few(unproven, mostInList), "\n    "))
	}
}

func counted(routes int) string {
	if routes == 1 {
		return "1 route was"
	}
	return fmt.Sprintf("%d routes were", routes)
}

func them(routes int) string {
	if routes == 1 {
		return "it"
	}
	return "them"
}

func quoted(list []string) []string {
	out := make([]string, len(list))
	for i, s := range list {
		out[i] = strconv.Quote(s)
	}
	return out
}

// withoutProof returns the reason for each route in a Proof with Unproven, or says what is wrong
// with such a Proof.
func withoutProof(proofs []Proof, wanted map[string][]wantedLoss) (reasons map[string]string, wrong string) {
	reasons = map[string]string{}
	for i, p := range proofs {
		if p.Unproven == "" {
			continue
		}
		name := fmt.Sprintf("Proof number %d has Unproven", i+1)
		switch {
		case strings.TrimSpace(p.Unproven) == "":
			return nil, name + ", but it says nothing"
		case p.Defence != "" || len(p.Runs) > 0:
			return nil, name + ", so it can have no Defence and no Runs"
		case len(p.Routes) == 0:
			return nil, name + " and needs Routes"
		}
		for _, s := range p.Routes {
			at, err := parsePattern(s)
			if err != nil || at.method == "" {
				return nil, fmt.Sprintf("%s and names %q; a route needs a method and a path, as in Spec.Rules", name, s)
			}
			if reasons[at.String()] != "" {
				return nil, "two reasons in Unproven are about " + at.String()
			}
			for _, d := range sortedKeys(wanted) {
				if slices.ContainsFunc(wanted[d], func(w wantedLoss) bool { return w.route == at.String() }) {
					return nil, "the Proof of " + d + " names " + at.String() + ", and so does one with Unproven; remove one of them"
				}
			}
			reasons[at.String()] = p.Unproven
		}
	}
	return reasons, ""
}

// wantedLoss is a route on which the loss of a defence must be noticed.
type wantedLoss struct {
	route string // as reports write it
	runs  []string
}

// byDefence sorts the proofs by defence, in the order in which they are given, or says what
// is wrong with them.
func byDefence(proofs []Proof) (defences []string, wanted map[string][]wantedLoss, wrong string) {
	if len(proofs) == 0 {
		return nil, nil, "ProveRoutes needs at least one Proof"
	}
	wanted = map[string][]wantedLoss{}
	for i, p := range proofs {
		switch {
		case p.Unproven != "":
			continue // see withoutProof
		case p.Defence == "":
			return nil, nil, fmt.Sprintf("Proof number %d needs a Defence, or a reason in Unproven", i+1)
		case len(p.Routes) == 0:
			return nil, nil, "the Proof of " + p.Defence + " needs Routes"
		case slices.Contains(p.Runs, ""):
			return nil, nil, "the Proof of " + p.Defence + " has an empty name in Runs"
		}
		note(&defences, p.Defence)
		for _, s := range p.Routes {
			at, err := parsePattern(s)
			if err != nil || at.method == "" {
				return nil, nil, fmt.Sprintf("the Proof of %s names %q; a route needs a method and a path, as in Spec.Rules", p.Defence, s)
			}
			if slices.ContainsFunc(wanted[p.Defence], func(w wantedLoss) bool { return w.route == at.String() }) {
				return nil, nil, "the Proof of " + p.Defence + " names " + at.String() + " twice"
			}
			wanted[p.Defence] = append(wanted[p.Defence], wantedLoss{at.String(), p.Runs})
		}
	}
	if len(defences) == 0 {
		return nil, nil, "ProveRoutes needs at least one Proof with a Defence"
	}
	return defences, wanted, ""
}

func (r *report) whyNotAttacked(route string) string {
	p, _ := parsePattern(route)
	for _, l := range r.leftOut {
		if slices.Contains(l.Routes, route) || slices.Contains(l.Routes, p.withMethod("").String()) {
			return "LeftOut leaves out"
		}
	}
	return "has no rule, or is not in Routes"
}

// proveLoss builds the application without one defence and judges each route.
func proveLoss(t *testing.T, build func(*testing.T, string) Spec, full *report, defence string, wanted []wantedLoss, races *raceProofs) {
	t.Helper()
	only := map[string]bool{}
	for _, w := range wanted {
		only[w.route] = true
	}
	r, trace := buildAndCheck(t, build, defence, only, full)
	if r == nil {
		return
	}
	if trace == nil && slices.ContainsFunc(wanted, func(w wantedLoss) bool { return len(w.runs) > 0 }) {
		const why = "its Proof has Runs, and that needs Spec.Trace"
		t.Errorf("\nUNPROVEN  %s: %s", defence, why)
		summarize(t, wholeTest(t), r, "UNPROVEN  "+shortLine(defence, mostInName)+": "+why)
		return
	}
	var guardedBy, texts []string
	routes, whole := map[string][]string{}, false // by text
	for _, w := range wanted {
		by, text, unclear := r.loss(full, w, trace)
		if text == "" {
			races.add(by)
			for _, f := range by {
				note(&guardedBy, f.short())
			}
			continue
		}
		note(&texts, text)
		routes[text] = append(routes[text], w.route)
		whole = whole || unclear
	}
	if len(guardedBy) > 0 {
		t.Logf("\nGUARDED  %s: without it, these are broken\n  %s", defence, strings.Join(guardedBy, "\n  "))
	}
	var problems []string
	for _, text := range texts {
		word, rest, _ := strings.Cut(text, "  ")
		first, more, _ := strings.Cut(rest, "\n")
		t.Errorf("\n%s  %s: %s\n  on:  %s\n%s", word, defence, first, strings.Join(routes[text], "\n       "), more)
		problems = append(problems, word+"  "+shortLine(defence, mostInName)+": "+first+
			"\n  on:  "+strings.Join(few(routes[text], mostInList), "\n       ")+"\n"+more)
	}
	if whole {
		t.Logf("\nWithout %s:\n%s", defence, r)
		problems = r.briefWithout(problems...)
	}
	if len(problems) > 0 {
		summarize(t, wholeTest(t), r, problems...)
	}
}

// loss judges one route of an application without a defence. It returns the findings that
// show the loss, or a text that begins with UNGUARDED or UNPROVEN. If unclear, the whole
// report helps to understand it.
func (r *report) loss(full *report, w wantedLoss, trace *Trace) (by []*finding, text string, unclear bool) {
	here := func(f *finding) bool {
		return !f.coverage && (f.route == w.route || f.route == "" && (len(f.routes) == 0 || slices.Contains(f.routes, w.route)))
	}
	var missed, unnamed []string
	for _, f := range r.proving(full) {
		if f.route != w.route {
			continue
		}
		if len(w.runs) == 0 {
			for name := range r.ranFor(f)[w.route] {
				note(&unnamed, name)
			}
		}
		if missing := r.ranFor(f).missing(w.route, w.runs); len(missing) > 0 {
			missed = missing
			continue
		}
		by = append(by, f)
	}
	ran := r.ranInAttacks()
	switch {
	case len(unnamed) > 0:
		slices.Sort(unnamed)
		return nil, "UNPROVEN  an attack succeeds without it, and reached code that the Proof does not name\n" +
			"  Add it to the Proof:  Runs: []string{" + strings.Join(quoted(unnamed), ", ") + "}", false
	case len(by) > 0:
		return by, "", false
	case len(missed) > 0:
		return nil, "UNPROVEN  an attack succeeds without it, but did not reach the code in its place " + inParens(missed) + "\n" +
			"  Something else differs from the complete application, and that may be what lets the attack through.", true
	case slices.ContainsFunc(r.findings, func(f *finding) bool { return here(f) && f.verdict == inconclusive }):
		return nil, "UNPROVEN  " + notJudged, true
	case slices.ContainsFunc(r.findings, func(f *finding) bool { return here(f) && f.lacks() && !r.known(f) }):
		return nil, "UNPROVEN  " + onlyAnswers, true
	case slices.ContainsFunc(slices.Concat(r.findings, r.accepted), func(f *finding) bool { return here(f) && f.verdict == broken }):
		return nil, "UNPROVEN  " + r.onlyAccepted(), true
	case r.heldOn[w.route] == 0:
		return nil, "UNPROVEN  without it, the route was not attacked; build must return the same Routes and Rules", true
	}
	missing := ran.missing(w.route, w.runs)
	if raced := r.ran[inRace].missing(w.route, missing); len(missing) > 0 && len(raced) == 0 {
		return nil, "UNGUARDED  " + onlyRaced(missing), false
	}
	if len(missing) > 0 {
		return nil, "UNPROVEN  no attack reached the code in its place " + inParens(missing) + "\n" +
			"  Something refused the requests earlier, or the application uses other code there.", false
	}
	text = "UNGUARDED  " + unguarded(trace, slices.Sorted(maps.Keys(ran[w.route])))
	if r.limits != full.limits {
		text += "\n  The time limits of the server are others here, and ProveRoutes tries no slow clients: those attacks are\n" +
			"  about the server, and not about one route. Name this defence in Prove."
	}
	if r.logUntried {
		text += "\n  Whether a secret is in the log was not tried here, because that is not about one route. If this defence\n" +
			"  keeps secrets out of the log, name it in Prove."
	}
	return nil, text, false
}
