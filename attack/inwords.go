package attack

import (
	"regexp"
	"slices"
)

// part is a place inside a word: a group of letters or of digits, or one other sign. A word may have more or
// fewer groups at another time, so a group is found by its distance from the start or the end of
// its word. A list may grow, so a word is found by its distance from the start or the marker.
type part struct {
	nearMarker bool
	word       int
	fromEnd    bool
	group      int
}

var group = regexp.MustCompile(`[A-Za-z]+|[0-9]+|.`)

// bothWords returns the words of the two looks.
func (w *watch) bothWords() (before, after []string) {
	if w.wordsOnce[0] == nil {
		w.wordsOnce = [2][]string{rawPieces(outcome{exchange: w.before}), rawPieces(outcome{exchange: w.after})}
	}
	return w.wordsOnce[0], w.wordsOnce[1]
}

// partsAt returns the part before and after. There is none if words were added or removed, because
// nobody knows then which belong together.
func (w *watch) partsAt(p part) (before, after string, ok bool) {
	a, b := w.bothWords()
	i := p.word
	if p.nearMarker {
		at := w.markerAt()
		if at < 0 {
			return "", "", false
		}
		i += at
	}
	if len(a) != len(b) || i < 0 || i >= len(a) {
		return "", "", false
	}
	before, ok = groupOf(a[i], p)
	if a[i] == b[i] {
		return before, before, ok
	}
	after, same := groupOf(b[i], p)
	return before, after, ok && same
}

func groupOf(word string, p part) (string, bool) {
	groups := group.FindAllString(word, -1)
	i := p.group
	if p.fromEnd {
		i = len(groups) - 1 - i
	}
	if i < 0 || i >= len(groups) {
		return "", false
	}
	return groups[i], true
}

// movedParts returns each part that changed between the two looks, in every way to find it.
func (w *watch) movedParts() []part {
	a, b := w.bothWords()
	if len(a) != len(b) {
		return nil
	}
	const reach = 12 // as in near
	var out []part
	marker := w.markerAt()
	for i := range a {
		if a[i] == b[i] {
			continue
		}
		for g := range group.FindAllString(a[i], -1) {
			for _, fromEnd := range []bool{false, true} {
				at := []part{{word: i, fromEnd: fromEnd, group: g}}
				if marker >= 0 && i-marker <= reach && marker-i <= reach {
					at = append(at, part{nearMarker: true, word: i - marker, fromEnd: fromEnd, group: g})
				}
				for _, p := range at {
					if x, y, ok := w.partsAt(p); ok && x != y {
						out = append(out, p)
					}
				}
			}
		}
	}
	return out
}

// inWords returns the parts of words that changed in each round with an attack and in none
// without one, although the whole word may have changed in both.
func (res repeated) inWords() []part {
	var out []part
	for _, p := range res.attacked[0].movedParts() {
		only := true
		for _, w := range res.inOrder {
			a, b, ok := w.partsAt(p)
			if only = ok && (a != b) == !w.idle; !only {
				break
			}
		}
		if only {
			out = append(out, p)
		}
	}
	return out
}

// letters reports whether one of the parts changed, and is no number and no time.
func (w *watch) letters(parts []part) bool {
	return slices.ContainsFunc(parts, func(p part) bool {
		a, b, _ := w.partsAt(p)
		return !slices.Equal(words(a), words(b))
	})
}

// stillAlone keeps looking at the object of an attack for a little more than a second, and returns
// those of the parts that did not change in that time. The others may belong to a clock. It is not
// sure if the object could not be seen for so long.
func (r *runner) stillAlone(pl plan, last *watch, parts []part) (still []part, sure bool) {
	if len(parts) == 0 {
		return nil, true
	}
	looked := 0
	r.lookOn(pl, last, func(w *watch) bool {
		looked++
		parts = slices.DeleteFunc(parts, func(p part) bool {
			a, b, ok := w.partsAt(p)
			return !ok || a != b
		})
		return len(parts) > 0
	})
	return parts, looked == looks
}
