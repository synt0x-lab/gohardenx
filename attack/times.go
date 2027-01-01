package attack

import (
	"regexp"
	"strings"
)

// aTime finds a time of day, together with the date before it. A time zone is not part of it,
// because it does not move on.
var aTime = regexp.MustCompile(`(?:` +
	`(?:(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)[a-z]*, )?` +
	`(?:\d{1,4}[-/.]\d{1,2}[-/.]\d{1,4}|(?:\d{1,2} )?[A-Z][a-z]{2,8} (?:\d{1,2},? )?\d{4})` +
	`[T ,]{1,2})?` +
	`\d{1,2}:\d{2}(?::\d{2}(?:[.,]\d+)?)?(?: ?[AaPp][Mm]\b)?`)

// withRestOfTime reports whether piece i changed because a clock moved on to the next minute, hour or
// day. The minute does not change a second time while the page is watched, but the seconds next to it
// do. So another piece of the same time must have changed together with it, and must also be one that
// moved by itself. A time that an attack wrote has no such piece.
func (w *watch) withRestOfTime(i int, moved func(int) bool) bool {
	from, to := w.timeAt(i)
	delta := w.delta()
	for k := from; k < to; k++ {
		if k != i && delta[k] == "true" && moved(k) {
			return true
		}
	}
	return false
}

// timeAt returns the pieces [from, to) of the time that piece i belongs to, if it is a time before and
// after the attack.
func (w *watch) timeAt(i int) (from, to int) {
	a, b := w.bothWords()
	if len(a) != len(b) {
		return 0, 0
	}
	from, to = timeIn(a, i)
	if f, t := timeIn(b, i); f != from || t != to {
		return 0, 0
	}
	return from, to
}

func timeIn(pieces []string, i int) (from, to int) {
	start := len(strings.Join(pieces[:i], ""))
	end := start + len(pieces[i])
	for _, m := range aTime.FindAllStringIndex(strings.Join(pieces, ""), -1) {
		if m[0] >= end || m[1] <= start {
			continue
		}
		from, at := -1, 0
		for k, p := range pieces {
			if at < m[1] && at+len(p) > m[0] {
				if from < 0 {
					from = k
				}
				to = k + 1
			}
			at += len(p)
		}
		return from, to
	}
	return 0, 0
}
