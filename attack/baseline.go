package attack

import (
	"cmp"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"time"
)

const baselineAbout = "What gohardenx found already when this file was created. The list can only get shorter. Everything else fails the test."

type baseline struct {
	About    string          `json:"about"`
	Schema   int             `json:"schema"`
	Created  string          `json:"created"`
	Until    string          `json:"until"`
	Attacks  []string        `json:"attacks"` // those that the file knows
	Accepted []baselineEntry `json:"accepted"`
}

type baselineEntry struct {
	Finding string   `json:"finding"`
	Route   string   `json:"route"`
	Actors  []string `json:"actors"`
	What    []string `json:"what"` // exactly what succeeded, if severalWays has the attack
}

func entryOf(f *finding) baselineEntry {
	sorted := func(s []string) []string { return slices.Compact(slices.Sorted(slices.Values(s))) }
	return baselineEntry{f.id, f.route, sorted(f.actors), sorted(f.what)}
}

func (e baselineEntry) sameAttack(f *finding) bool { return e.Finding == f.id && e.Route == f.route }

// covers reports whether the entry is about the finding, with all of its actors and everything that
// succeeded. A vague one never is, because the finding has more.
func (e baselineEntry) covers(f *finding) bool {
	return e.sameAttack(f) && len(without(f.actors, e.Actors)) == 0 && len(e.news(f)) == 0
}

// vague reports whether the entry lacks what succeeded, as those of v0.2.0 do.
func (e baselineEntry) vague() bool { return hasWays(e.Finding, e.Route) && len(e.What) == 0 }

// news returns what the finding has and the entry does not accept.
func (e baselineEntry) news(f *finding) []string {
	return slices.DeleteFunc(slices.Clone(f.what), func(now string) bool {
		return slices.ContainsFunc(e.What, func(old string) bool { return noNews(old, now) })
	})
}

// touches reports whether the entry is about a part of the finding.
func (e baselineEntry) touches(f *finding) bool {
	some := func(old, now []string) bool { return len(without(old, now)) < len(old) }
	// How bad it is says nothing about which of several findings the entry means.
	ways := without(e.What, []string{changesIt, showsIt, answersIt, noSameSite, fromAnyway})
	return e.sameAttack(f) && some(e.Actors, f.actors) && (len(ways) == 0 || some(ways, f.what))
}

// inFileWords is one line. Nothing is left out, because somebody has to decide about each part.
func inFileWords(what []string) string {
	parts := make([]string, len(what))
	for i, s := range what {
		parts[i] = fromFile(s)
	}
	return strings.Join(parts, "; ")
}

func (e baselineEntry) String() string {
	s := e.Finding + "  " + e.Route
	if len(e.Actors) > 0 {
		s += " (" + strings.Join(e.Actors, ", ") + ")"
	}
	if len(e.What) > 0 {
		return fromFile(s) + ", only: " + inFileWords(e.What)
	}
	return fromFile(s)
}

func (b baseline) String() string {
	attacks, accepted := make([]string, len(b.Attacks)), make([]string, len(b.Accepted))
	for i, id := range b.Attacks {
		attacks[i] = inJSON(id)
	}
	for i, e := range b.Accepted {
		fields := []string{field("finding", e.Finding), field("route", e.Route), field("actors", e.Actors)}
		if len(e.What) > 0 {
			fields = append(fields, field("what", e.What))
		}
		accepted[i] = object(fields...)
	}
	return "{\n  \"about\": " + inJSON(b.About) + ",\n  \"schema\": 1,\n  \"created\": " + inJSON(b.Created) + ",\n  \"until\": " + inJSON(b.Until) +
		",\n  \"attacks\": " + lines("  ", attacks) + ",\n  \"accepted\": " + lines("  ", accepted) + "\n}\n"
}

// invalid says what is wrong with a file that could be read. All days are in UTC.
func (b baseline) invalid() string {
	created, err := time.Parse(time.DateOnly, b.Created)
	until, err2 := time.Parse(time.DateOnly, b.Until)
	switch {
	case err != nil || err2 != nil:
		return "created and until must be dates, such as \"2027-01-31\""
	case created.After(today()):
		return "created is in the future"
	case until.After(created.AddDate(1, 0, 0)):
		return "until is more than a year after created"
	}
	for _, id := range b.Attacks {
		if attackByID(id) == nil {
			return "attacks has an ID that this version of gohardenx does not know: " + fromFile(id)
		}
	}
	for _, e := range b.Accepted {
		if !slices.Contains(b.Attacks, e.Finding) {
			return "accepted has a finding that is not in attacks: " + fromFile(e.Finding)
		}
	}
	return ""
}

func (b baseline) expired() bool {
	last, _ := time.Parse(time.DateOnly, b.Until)
	return !today().Before(last.AddDate(0, 0, 1))
}

// useBaseline takes the findings that the file accepts out of the way, or updates the file.
func (r *report) useBaseline(file string, update bool, test string) {
	r.splitNoRule()
	defer r.joinNoRule()
	doubt := slices.ContainsFunc(r.findings, func(f *finding) bool { return f.verdict == inconclusive })

	var old baseline
	err := readFile(file, &old)
	missing := errors.Is(err, fs.ErrNotExist)
	if err == nil {
		if why := old.invalid(); why != "" {
			err = errors.New(why)
		}
	}
	if err != nil {
		old = baseline{}
	}
	old.Accepted = r.splitVisitor(old.Accepted)
	r.baselineFile, r.baseline = file, old
	switch {
	case err != nil && !missing:
		r.aboutFile("the baseline cannot be read", file+": "+err.Error(), nil)
		return
	case missing && !update:
		r.aboutFile("the baseline does not exist", "create it with "+updateCommand(baselineKind, test)+
			"; it accepts what is broken now, for a year at most", nil)
		return
	case missing:
		now := today().UTC()
		r.baseline = baseline{Created: now.Format(time.DateOnly), Until: now.AddDate(1, 0, 0).Format(time.DateOnly)}
		old = r.baseline
	case len(old.Accepted) == 0 && old.expired():
		return
	case old.expired():
		r.aboutFile("the baseline has expired", "it was valid until "+old.Until+
			", and accepts nothing any more; fix what is broken, or accept single findings with Exceptions", nil)
		return
	}
	fresh := without(without(activeAttacks(), r.notTried), old.Attacks) // all, if the file is new
	kept, stale, vague := r.acceptOld(old.Accepted)
	switch {
	case doubt && update:
		r.aboutFile("the baseline was not written", "something could not be judged, and may hide a finding", nil)
	case doubt:
		note(&r.notCompared, file) // what was not found may only be hidden
	case update:
		r.findings = slices.DeleteFunc(r.findings, func(f *finding) bool {
			if f.exception != nil || !slices.Contains(fresh, f.id) {
				return false
			}
			kept = append(kept, entryOf(f))
			r.inBaseline = append(r.inBaseline, f)
			return true
		})
		slices.SortFunc(kept, func(a, b baselineEntry) int {
			return cmp.Or(byPath(a.Route, b.Route), strings.Compare(a.Finding, b.Finding), slices.Compare(a.Actors, b.Actors), slices.Compare(a.What, b.What))
		})
		attacks := slices.Sorted(slices.Values(slices.Concat(old.Attacks, fresh)))
		r.store(baselineKind, file, baseline{baselineAbout, fileSchema, old.Created, old.Until, slices.Compact(attacks), kept}.String())
	default:
		if len(vague) > 0 {
			r.aboutFile("the baseline does not say what exactly it accepts", "it is from an older version, and these attacks can succeed in several ways; "+
				"look at each line first, because it shows what succeeds now, and that may be more or something else than then; if you still accept it, run "+
				updateCommand(baselineKind, test)+" and commit the change; the date stays", vague)
		}
		if len(stale) > 0 {
			r.aboutFile("the baseline lists what was not found any more", "it is fixed, left out, or accepted by an Exception; run "+
				updateCommand(baselineKind, test)+" and commit the change, so that it cannot come back unnoticed", stale)
		}
		if len(fresh) > 0 {
			r.aboutFile("there are attacks that the baseline does not know", "this version of gohardenx is newer than the file, or the Spec asks for more "+
				"than before, for example with Sessions, AccountIn or access.Link; run "+updateCommand(baselineKind, test)+
				" and commit the change; only this time, it also accepts what these new attacks find, and the date stays", fresh)
		}
	}
}

// splitVisitor gives the visitor an entry of their own where a file from before visitorSince has them
// among the others, under the ID that the finding had then. It accepts no more than before: if the
// rule is another one now, that ID is another one too, and the entry stays as it is.
func (r *report) splitVisitor(entries []baselineEntry) []baselineEntry {
	var out []baselineEntry
	for _, e := range entries {
		if !slices.Contains(e.Actors, Anonymous) || !slices.ContainsFunc(r.findings, func(f *finding) bool {
			return f.before != "" && f.before == e.Finding && f.route == e.Route && f.exception == nil
		}) {
			out = append(out, e)
			continue
		}
		out = append(out, baselineEntry{visitorGetsIn, e.Route, []string{Anonymous}, e.What})
		if e.Actors = without(e.Actors, []string{Anonymous}); len(e.Actors) > 0 {
			out = append(out, e)
		}
	}
	return out
}

// acceptOld takes out the findings that an entry covers. It returns the entries that are
// still true, how the list must change, and what is found where an entry does not say what it accepts.
func (r *report) acceptOld(entries []baselineEntry) (kept []baselineEntry, stale, vague []string) {
	left := slices.Clone(entries)
	take := func(fits func(*finding, baselineEntry) bool) {
		r.findings = slices.DeleteFunc(r.findings, func(f *finding) bool {
			i := slices.IndexFunc(left, func(e baselineEntry) bool { return f.exception == nil && fits(f, e) })
			if i < 0 {
				return false
			}
			now, old := entryOf(f), left[i]
			switch sameActors := sameNames(now.Actors, old.Actors); {
			case old.vague():
				vague = append(vague, now.String())
			case !sameNames(now.What, old.What):
				stale = append(stale, "! "+old.String()+" -> "+now.String())
			case !sameActors:
				stale = append(stale, "! "+old.String()+" -> "+strings.Join(now.Actors, ", "))
			}
			kept = append(kept, entryOf(f))
			r.inBaseline = append(r.inBaseline, f)
			left = slices.Delete(left, i, i+1)
			return true
		})
	}
	// The closest ones first, so that the others get what is left.
	take(func(f *finding, e baselineEntry) bool {
		return e.covers(f) && sameNames(f.actors, e.Actors) && sameNames(f.what, e.What)
	})
	take(func(f *finding, e baselineEntry) bool { return e.covers(f) && sameNames(f.actors, e.Actors) })
	take(func(f *finding, e baselineEntry) bool { return e.covers(f) })
	older := func(f *finding, e baselineEntry) bool {
		return e.vague() && e.sameAttack(f) && len(without(f.actors, e.Actors)) == 0
	}
	take(func(f *finding, e baselineEntry) bool { return older(f, e) && sameNames(f.actors, e.Actors) })
	take(older)

	for _, f := range r.findings {
		if f.exception != nil {
			continue
		}
		var others, what []string
		for _, e := range entries {
			if e.sameAttack(f) {
				if len(e.news(f)) > 0 && !e.vague() {
					what = append(what, e.What...)
				} else {
					others = append(others, e.Actors...)
				}
			}
		}
		if len(others) > 0 && len(without(f.actors, others)) == 0 {
			f.inFile = "it has one finding like this, and this is another one"
		} else if len(others) > 0 {
			slices.Sort(others)
			f.inFile = "it has this only for " + fromFile(strings.Join(slices.Compact(others), ", "))
		} else if len(what) > 0 {
			slices.Sort(what)
			f.inFile = "it has only this: " + inFileWords(slices.Compact(what))
		}
		// More than before: the entry is not fixed, but it does not cover this.
		if i := slices.IndexFunc(left, func(e baselineEntry) bool { return e.touches(f) }); i >= 0 {
			kept = append(kept, left[i])
			left = slices.Delete(left, i, i+1)
		}
	}
	for _, e := range left {
		stale = append(stale, "- "+e.String())
	}
	return kept, stale, vague
}

func (r *report) emptyBaseline() []string {
	if r.baselineFile != "" && r.baseline.Schema != 0 && len(r.baseline.Accepted) == 0 {
		return []string{r.baselineFile}
	}
	return nil
}

func activeAttacks() []string {
	var out []string
	for _, e := range catalog {
		if e.Retired == "" {
			out = append(out, e.ID)
		}
	}
	slices.Sort(out)
	return out
}

// splitNoRule makes a finding for each route without a rule, so that one more is noticed.
func (r *report) splitNoRule() {
	var out []*finding
	for _, f := range r.findings {
		if f.id != routeNoRule {
			out = append(out, f)
			continue
		}
		for i, route := range f.noRule {
			one := noRules([]string{route}, f.list[i:i+1])
			one.route, one.title = route, attackByID(routeNoRule).Title
			out = append(out, &one)
		}
	}
	r.findings = out
}

// joinNoRule puts together what is left, as the report shows it without a baseline.
func (r *report) joinNoRule() {
	var routes, copied []string
	at := -1
	for i, f := range r.findings {
		if f.id == routeNoRule {
			if at < 0 {
				at = i
			}
			routes, copied = append(routes, f.route), append(copied, f.list...)
		}
	}
	if at < 0 {
		return
	}
	one := noRules(routes, copied)
	r.findings[at] = &one
	r.findings = slices.DeleteFunc(r.findings, func(f *finding) bool { return f != &one && f.id == routeNoRule })
}
