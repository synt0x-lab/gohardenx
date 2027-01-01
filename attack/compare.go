package attack

import (
	"html"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// Answers are compared piece by piece. A piece may differ only if it is proven
// to be random: it must also change between answers to the same request.

// surely is how often two requests are repeated, in turn, before a difference between them is
// believed. Text that changes by chance, such as a list in random order, can look like a constant
// difference: with two texts, one time in four for each round. A page has many such places. With
// twelve rounds, it is less than one in eight million for each place.
const surely = 12

type comparison int

const (
	unclear comparison = iota
	alike
	different
)

// compare looks for a constant difference between two groups of answers. Each
// group holds the answers to one request that was repeated; the requests of
// the two groups must have been sent in turn, so that a clock or a counter
// changes within both.
func compare(a, b [][]string) comparison {
	lenA, okA := sameLen(a)
	lenB, okB := sameLen(b)
	if !okA || !okB {
		return unclear
	}
	if lenA != lenB {
		return different
	}
	result := alike
	for i := range lenA {
		switch comparePiece(a, b, i) {
		case different:
			return different
		case unclear:
			result = unclear
		}
	}
	return result
}

func comparePiece(a, b [][]string, i int) comparison {
	varA, varB := varies(a, i), varies(b, i)
	switch {
	case varA && varB && differentAffix(a, b, i), !varA && !varB && a[0][i] != b[0][i]:
		return different
	case varA != varB:
		return unclear
	}
	return alike
}

// differentAffix finds a constant reason that is glued to a random value, as in
// "forbidden-x7f3" and "missing-k2p9". Prefixes that only a clock, a counter or
// chance made longer still begin alike. The end of a counter may be constant
// within each group if it grows by ten per round, so an ending counts only from
// a separator on.
func differentAffix(a, b [][]string, i int) bool {
	pa, pb := commonPrefix(a, i, false), commonPrefix(b, i, false)
	if !strings.HasPrefix(pa, pb) && !strings.HasPrefix(pb, pa) {
		return true
	}
	return fromSeparator(commonPrefix(a, i, true)) != fromSeparator(commonPrefix(b, i, true))
}

// commonPrefix returns what piece i begins with in every answer. With
// backwards, the pieces are read from the end, and so is the result.
func commonPrefix(group [][]string, i int, backwards bool) string {
	var p string
	for n, g := range group {
		s := []byte(g[i])
		if backwards {
			slices.Reverse(s)
		}
		if n == 0 {
			p = string(s)
		}
		k := 0
		for k < len(p) && k < len(s) && p[k] == s[k] {
			k++
		}
		p = p[:k]
	}
	return p
}

// fromSeparator cuts a reversed ending after its last separator. An ending
// without a letter is not a reason.
func fromSeparator(s string) string {
	s = s[:strings.LastIndexAny(s, "-_./")+1]
	if !strings.ContainsFunc(s, unicode.IsLetter) {
		return ""
	}
	return s
}

// compareAnswers compares answers as they are, and also without what the
// request put there. A piece that is alike in one of the two ways is enough: a
// number such as an ID can also occur by chance, for example in the time.
func compareAnswers(a, b []outcome) comparison {
	split := func(group []outcome, f func(outcome) []string) [][]string {
		out := make([][]string, len(group))
		for i, o := range group {
			out[i] = f(o)
		}
		return out
	}
	rawA, rawB := split(a, rawPieces), split(b, rawPieces)
	raw := compare(rawA, rawB)
	if raw == alike {
		return alike
	}
	a2, b2 := split(a, answerPieces), split(b, answerPieces)
	n, ok := sameLen(append(slices.Clone(rawA), rawB...))
	if m, same := sameLen(append(slices.Clone(a2), b2...)); !ok || !same || n != m {
		return compare(a2, b2)
	}
	result := alike
	for i := range n {
		if comparePiece(rawA, rawB, i) == alike {
			continue
		}
		switch comparePiece(a2, b2, i) {
		case different:
			return different
		case unclear:
			result = unclear
		}
	}
	return result
}

func rawPieces(o outcome) []string { return answerPieces(outcome{exchange: o.exchange}) }

// matches reports whether one answer equals a group of repeated answers,
// except where those differ among themselves.
func matches(one []string, group [][]string) bool {
	n, ok := sameLen(group)
	if !ok || n != len(one) {
		return false
	}
	for i := range one {
		if !varies(group, i) && one[i] != group[0][i] {
			return false
		}
	}
	return true
}

func sameLen(group [][]string) (int, bool) {
	if len(group) == 0 {
		return 0, false
	}
	for _, g := range group {
		if len(g) != len(group[0]) {
			return 0, false
		}
	}
	return len(group[0]), true
}

func varies(group [][]string, i int) bool {
	for _, g := range group {
		if g[i] != group[0][i] {
			return true
		}
	}
	return false
}

// piece is a word, in which a random token always fits whole, or the text
// between two words. An equals sign only ends a word, as in base64: in
// "csrf=token", the name must not count as a part of the token.
var piece = regexp.MustCompile(`[A-Za-z0-9_\-+/.]+=*|[^A-Za-z0-9_\-+/.]+`)

// answerPieces holds the status, the redirect and the body.
func answerPieces(o outcome) []string {
	out := append([]string{strconv.Itoa(o.status)}, pieces(o.header.Get("Location"), o)...)
	return append(append(out, "\n"), pieces(o.body, o)...)
}

// pieces splits a text after removing what the request itself put there.
func pieces(s string, o outcome) []string {
	s = decode(s)
	if len(o.path) > 1 {
		s = replaceWord(s, o.path)
	}
	for _, name := range sortedKeys(o.params) {
		if v := o.params[name]; v != "" {
			s = replaceWord(s, v)
		}
	}
	return piece.FindAllString(s, -1)
}

var percent = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)

// decode undoes HTML and URL escaping, so that a token or a path looks the
// same wherever it occurs.
func decode(s string) string {
	return percent.ReplaceAllStringFunc(html.UnescapeString(s), func(x string) string {
		n, _ := strconv.ParseUint(x[1:], 16, 8)
		return string([]byte{byte(n)})
	})
}

// replaceWord replaces word only where it stands alone: a short number may
// also occur inside a random token. A word that begins with a slash may follow
// the name of a host.
func replaceWord(s, word string) string {
	const instead = "_id_" // a word, so that the text is split as before
	var b strings.Builder
	for from := 0; ; {
		i := strings.Index(s[from:], word)
		if i < 0 {
			b.WriteString(s[from:])
			return b.String()
		}
		start, end := from+i, from+i+len(word)
		b.WriteString(s[from:start])
		if (start == 0 || !inWord(word[0]) || !inWord(s[start-1])) && (end == len(s) || !inWord(s[end])) {
			b.WriteString(instead)
		} else {
			b.WriteString(word)
		}
		from = end
	}
}

func inWord(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || c == '-'
}

// isRefusal reports whether an answer without an error status is known to be a
// refusal: the answer to an anonymous visitor on any LoginCheck, or a page from
// Spec.Refusals.
func (r *runner) isRefusal(out outcome, actor string) bool {
	if out.status >= 400 {
		return false
	}
	// One more sample, taken after the answer: a clock on the page then shows
	// up as a difference between the samples.
	for _, l := range r.logins {
		group := l.refusal
		if res, prob := r.openLogin(session{}, l.pattern); prob == nil {
			group = append(group[:len(group):len(group)], outcome{exchange: res, path: l.pattern.path})
		}
		if equalsRefusal(out, group) || onlyByChance(out, group, func(n int) outcome {
			if n == len(l.more) {
				res, _ := r.openLogin(session{}, l.pattern) // without an answer, it is like no sample
				l.more = append(l.more, outcome{exchange: res, path: l.pattern.path})
			}
			return l.more[n]
		}) {
			return true
		}
	}
	if r.spec.Refusals == nil {
		return false
	}
	first, second := r.spec.Refusals(actor), r.spec.Refusals(actor)
	for i := range min(len(first), len(second)) {
		group := []outcome{first[i].outcome(out), second[i].outcome(out)}
		if equalsRefusal(out, group) || onlyByChance(out, group, func(n int) outcome {
			more := r.refusals[actor]
			if n == len(more) {
				more = append(more, r.spec.Refusals(actor))
				r.refusals[actor] = more
			}
			if i >= len(more[n]) {
				return outcome{}
			}
			return more[n][i].outcome(out)
		}) {
			return true
		}
	}
	return false
}

// onlyByChance is for a refusal with a text that is one of a few, such as a tip of the day. The group is too
// small to show all of them. So more answers are taken, and each text that is not as in the group must be in
// one of them at the same place. They are kept: a LoginCheck is asked at most 2*surely times for this in the
// whole run, half as often if none of these places ever changes, and never if the answer has another form.
func onlyByChance(out outcome, group []outcome, more func(n int) outcome) bool {
	if !sameForm(out, group) {
		return false
	}
	split := [2]func(outcome) []string{bodyPieces, func(o outcome) []string { return bodyPieces(outcome{exchange: o.exchange}) }}
	var open [2][]int // places where the answer has another text, for each way to split it
	for k, f := range split {
		one, all := f(out), make([][]string, len(group))
		for i, g := range group {
			all[i] = f(g)
		}
		if n, ok := sameLen(all); !ok || n != len(one) {
			continue
		}
		for i := range one {
			if !varies(all, i) && one[i] != all[0][i] {
				open[k] = append(open[k], i)
			}
		}
	}
	changes := false
	for n := range 2 * surely {
		if len(open[0])+len(open[1]) == 0 || n == surely && !changes {
			return false
		}
		g := more(n)
		if !sameForm(out, []outcome{g}) {
			continue
		}
		for k, f := range split {
			one, first, now := f(out), f(group[0]), f(g)
			if len(open[k]) == 0 || len(now) != len(one) {
				continue
			}
			open[k] = slices.DeleteFunc(open[k], func(i int) bool {
				changes = changes || now[i] != first[i]
				return now[i] == one[i]
			})
			if len(open[k]) == 0 {
				return true
			}
		}
	}
	return false
}

// sameForm reports whether the answer has the status and the redirect of the group.
func sameForm(out outcome, group []outcome) bool {
	for _, g := range group {
		if g.status != out.status && (!isRedirect(g.status) || !isRedirect(out.status)) {
			return false
		}
	}
	return sameRedirect(out, group)
}

func equalsRefusal(out outcome, group []outcome) bool {
	if !sameForm(out, group) {
		return false
	}
	bodies, raw := make([][]string, len(group)), make([][]string, len(group))
	for i, g := range group {
		bodies[i], raw[i] = bodyPieces(g), bodyPieces(outcome{exchange: g.exchange})
	}
	// Go sends a redirect without a body unless the method is GET.
	return isRedirect(out.status) && out.body == "" || matches(bodyPieces(out), bodies) ||
		matches(bodyPieces(outcome{exchange: out.exchange}), raw)
}

// bodyPieces leaves out the target of the redirect, which Go repeats in the
// body and which is compared on its own.
func bodyPieces(o outcome) []string {
	body := decode(o.body)
	if to := decode(o.header.Get("Location")); to != "" {
		body = strings.ReplaceAll(body, to, "@")
	}
	return pieces(body, o)
}

// sameRedirect compares the targets of redirects. A parameter of the target
// must be the same as in the group, or hold only the address of the request
// itself, as "next" or "return_to" do.
func sameRedirect(out outcome, group []outcome) bool {
	to, err := url.Parse(out.header.Get("Location"))
	if err != nil {
		return false
	}
	known := make([]url.Values, len(group))
	for i, g := range group {
		u, err := url.Parse(g.header.Get("Location"))
		if err != nil || u.Scheme != to.Scheme || u.Host != to.Host || u.User.String() != to.User.String() ||
			u.Path != to.Path || u.Fragment != to.Fragment {
			return false
		}
		known[i], err = url.ParseQuery(u.RawQuery)
		if err != nil {
			return false
		}
	}
	query, err := url.ParseQuery(to.RawQuery)
	if err != nil {
		return false
	}
	for key, values := range query {
		for n, v := range values {
			var samples [][]string
			for i, k := range known {
				if n < len(k[key]) {
					samples = append(samples, pieces(k[key][n], group[i]))
				}
			}
			if !isOwnAddress(v, out) && (len(samples) != len(group) || !matches(pieces(v, out), samples)) {
				return false
			}
		}
	}
	return true
}

func isOwnAddress(v string, out outcome) bool {
	u, err := url.Parse(v)
	if err != nil || u.Fragment != "" || u.User != nil || u.Host != "" && u.Host != out.host {
		return false
	}
	return u.RawQuery == "" && (u.Path == "/" || u.Path == out.path) ||
		u.Path == out.path && u.RawQuery == out.query
}

func isRedirect(status int) bool { return status >= 300 && status < 400 }

// redirectsToLogin is the weaker question for an allowed actor.
func (r *runner) redirectsToLogin(out outcome) bool {
	return isRedirect(out.status) && slices.ContainsFunc(r.logins, func(l *login) bool {
		return isRedirect(l.refusal[0].status) && redirectPath(out.exchange) == redirectPath(l.refusal[0].exchange)
	})
}

func redirectPath(e exchange) string {
	u, err := url.Parse(e.header.Get("Location"))
	if err != nil {
		return ""
	}
	return u.Path
}

// outcome turns the page into an answer to the same request as like.
func (p Refusal) outcome(like outcome) outcome {
	status := p.Status
	if status == 0 {
		status = http.StatusOK
	}
	h := http.Header{}
	if p.Location != "" {
		h.Set("Location", p.Location)
	}
	return outcome{exchange: exchange{status: status, header: h, body: p.Body},
		path: like.path, params: like.params}
}
