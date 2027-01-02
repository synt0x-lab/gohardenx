package attack

import (
	"net/http"
	"regexp"
	"slices"
	"strings"
)

// A GET that changes something can be started by a link or an image on any page,
// and by whatever loads links in advance.

// attackByLink looks at the object before and after a GET of an allowed actor. One
// who owns the object and one who does not are enough. The rule may let everybody in and
// the application only the owner, or the owner's visit alone may change something. So an
// own object is tried even if the rule does not ask for it.
func (r *runner) attackByLink(pl plan, got, maybe []success) {
	route := pl.pattern.String()
	if pl.primary == "" || r.spec.Objects[pl.primary].Read == "" {
		note(&r.report.getUnchecked, route)
		return
	}
	var cells []cell
	for _, g := range slices.Concat(got, maybe) {
		cells = append(cells, g.cell)
	}
	tried := map[[2]bool]bool{} // own or not, of a user or of a group
	for i, c := range append(cells, r.ownCells(pl)...) {
		what := [2]bool{r.relationOf(c.name, c.owner).own(), slices.Contains(r.users, c.owner)}
		if tried[what] {
			continue
		}
		c.allowed, c.link = false, true // a change that cannot be explained must be reported
		out := r.attempt(pl, c)
		// Who was turned away shows nothing, so the next one is tried.
		tried[what] = i < len(got) || out.problem != nil || out.changed || out.status < 400
		f := proven(getWrites, route)
		f.advised, f.evidence = true, "Read showed something else after the request of an allowed actor; a link or an image on any page can send it, so use POST"
		f.repeat = route + " as " + c.name + " (credentials omitted)"
		switch {
		case out.problem != nil:
			r.undecided(pl.pattern, *out.problem, c.name)
		case !out.changed && i >= len(got):
			// Nothing proves that this actor got through.
		case !out.changed:
			r.report.hold(route, false)
			if pl.request.CountsViews {
				note(&r.report.countsNothing, route)
			}
		case !out.seen.numbersOnly():
			r.report.add(f, c.name, "", out.status)
		case pl.request.CountsViews:
			note(&r.report.countsViews, route)
		default:
			r.undecided(pl.pattern, problem{title: "a GET request changes numbers or times of the object", status: out.status,
				reason: "this may be a counter of views, or a state that is stored as a number; if it is only a counter or a time, set CountsViews"}, c.name)
		}
	}
}

var (
	word     = regexp.MustCompile(`[\p{L}\p{N}]+`)
	timeWord = regexp.MustCompile(`^(\d+(t\d+)?z?|jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec|january|february|march|april|june|july|august|september|october|november|december|` +
		`mon|tue|wed|thu|fri|sat|sun|monday|tuesday|wednesday|thursday|friday|saturday|sunday|am|pm|gmt|utc|never|just|now|ago|last|time|view|viewed|visit|visited|seen|opened|hit|second|minute|hour|day|today|yesterday)$`)
	digits = regexp.MustCompile(`\d+`)
)

// words returns the text without numbers and times, and without the English words
// that usually stand next to them. "1 view" and "2 views" are
// the same.
func words(s string) []string {
	var out []string
	for _, w := range word.FindAllString(strings.ToLower(decode(s)), -1) {
		if w = strings.TrimSuffix(w, "s"); w != "" && !timeWord.MatchString(w) {
			out = append(out, digits.ReplaceAllString(w, "0"))
		}
	}
	return out
}

// numbersOnly reports whether everything that changed is a number or a time.
// What also changes without the request is left out.
func (w *watch) numbersOnly() bool {
	if w.before.status != w.after.status || w.wordy {
		return false
	}
	before, after := rawPieces(outcome{exchange: w.before}), rawPieces(outcome{exchange: w.after})
	if len(before) == len(after) {
		var a, b []string
		for i := range before {
			byItself := slices.ContainsFunc(w.idles, func(o *watch) bool {
				d := o.delta()
				return len(d) == len(before) && d[i] == "true"
			})
			if !byItself {
				a, b = append(a, before[i]), append(b, after[i])
			}
		}
		before, after = a, b
	}
	return slices.Equal(words(strings.Join(before, "")), words(strings.Join(after, "")))
}

// byLink says which methods attackByLink is about.
func byLink(p pattern) bool { return p.method == http.MethodGet }
