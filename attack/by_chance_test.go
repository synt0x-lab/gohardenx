package attack

import (
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
)

// Pages of two lengths. All answers of one length differ by chance, but the others have both texts.
func TestDiffersInTurnLengths(t *testing.T) {
	const long = " and more"
	twelve := func(short, other string) (out [][]string) {
		for i := range surely {
			s := short
			if i%2 == 1 {
				s = other + long
			}
			out = append(out, piece.FindAllString(strings.ReplaceAll(s, "#", tokenAt(len(short), i)), -1))
		}
		return out
	}
	for name, tt := range map[string]struct {
		a, b [2]string // the short page and the long one
		want comparison
	}{
		"by chance":                       {[2]string{"yes", "no"}, [2]string{"no", "yes"}, unclear},
		"by chance, only one comes again": {[2]string{"yes", "no"}, [2]string{"no", "no"}, unclear},
		"the other one comes again":       {[2]string{"no", "no"}, [2]string{"yes", "no"}, unclear},
		"always":                          {[2]string{"wrong", "wrong"}, [2]string{"unknown", "unknown"}, different},
		"only on the short page":          {[2]string{"wrong", "locked"}, [2]string{"unknown", "locked"}, different},
		"a menu has both words":           {[2]string{"wrong: wrong unknown", "wrong: wrong unknown"}, [2]string{"unknown: wrong unknown", "unknown: wrong unknown"}, different},
		"glued to a token":                {[2]string{"wrong-#", "wrong-#"}, [2]string{"unknown-#", "unknown-#"}, different},
		"glued, by chance":                {[2]string{"wrong-#", "unknown-#"}, [2]string{"unknown-#", "wrong-#"}, unclear},
		"glued to the end":                {[2]string{"#-wrong", "#-wrong"}, [2]string{"#-unknown", "#-unknown"}, different},
		"to the end, by chance":           {[2]string{"#-wrong", "#-unknown"}, [2]string{"#-unknown", "#-wrong"}, unclear},
		"to the end of one":               {[2]string{"#-wrong", "#-wrong"}, [2]string{"#", "#"}, different},
		"to the end of one, by chance":    {[2]string{"#-wrong", "#"}, [2]string{"#", "#-wrong"}, unclear},
		"to the end of the other one":     {[2]string{"#", "#"}, [2]string{"#-wrong", "#-wrong"}, different},
		"of the other one, by chance":     {[2]string{"#", "#-wrong"}, [2]string{"#-wrong", "#"}, unclear},
		"the same":                        {[2]string{"no", "no"}, [2]string{"no", "no"}, alike},
		"by chance, and a real one":       {[2]string{"yes: wrong", "no: wrong"}, [2]string{"no: unknown", "yes: unknown"}, different},
	} {
		if got := differsInTurn(twelve(tt.a[0], tt.a[1]), twelve(tt.b[0], tt.b[1])).comparison; got != tt.want {
			t.Errorf("%s: got %v, want %v", name, got, tt.want)
		}
	}

	for _, tt := range []struct {
		a, b string // one letter for each round
		want int
	}{{"abccc", "bbccc", 3}, {"abccc", "bbcbc", 0}, {"abccc", "bbbbb", 0}, {"bbbbb", "abccc", 0}, {"abbcc", "bbbcc", 0}, {"cccc", "cccc", 4}, {"abcde", "abcde", 0}} {
		rows := func(s string) [][]string { return rows(strings.Split(s, "")) }
		if got := sameAtTheEnd(rows(tt.a), rows(tt.b)); got != tt.want {
			t.Errorf("%s and %s: got %d, want %d", tt.a, tt.b, got, tt.want)
		}
	}

	// The page after both were locked has a word of the answers before, for so many rounds.
	for locked, want := range []comparison{unclear, unclear, unclear, different, different} {
		a, b := twelve("wrong password", "wrong password"), twelve("wrong account", "wrong account")
		page := piece.FindAllString("this account and the password are locked", -1)
		if locked == 0 {
			a[2] = page // not at the end
		}
		for i := surely - locked; i < surely; i++ {
			a[i], b[i] = page, page
		}
		if got := differsInTurn(a, b).comparison; got != want {
			t.Errorf("locked for %d rounds: got %v, want %v", locked, got, want)
		}
	}
}

// A refusal without an error status that has a tip of the day. The first samples do not show each tip.
func TestRefusalWithTips(t *testing.T) {
	always := func(tip string) func(int) string { return func(int) string { return tip } }
	from := func(first int, tip string) func(int) string { // another tip from this time on
		return func(n int) string {
			if n >= first {
				return tip
			}
			return "a"
		}
	}
	for name, tt := range map[string]struct {
		tip     func(n int) string // on the page for the visitor, or in Refusals, the time n that it is asked for
		page    string             // that everybody but root gets; # is the tip
		want    string
		visitor int // how often LoginCheck was asked without a login; 0 is not checked
	}{
		"the usual tip":             {always("a"), "sorry, no access. tip: a", "", 0},
		"another one, soon":         {from(6, "b"), "sorry, no access. tip: b", "", 0},
		"another one, late":         {from(20, "b"), "sorry, no access. tip: b", "?", 0},
		"two take turns, then":      {func(n int) string { return []string{"a", "a", "a", "a", "c"}[n%5][:1] }, "sorry, no access. tip: c", "", 0},
		"late, but it changed":      {func(n int) string { return map[bool]string{true: "b", false: from(8, "c")(n)}[n >= 20] }, "sorry, no access. tip: b", "", 0},
		"never this one":            {from(6, "c"), "sorry, no access. tip: b", "?", 0},
		"another word, never seen":  {from(6, "b"), "hello, no access. tip: b", "?", 0},
		"another form":              {from(6, "b"), "hello", "?", 0},
		"an error in between":       {func(n int) string { return map[bool]string{true: "", false: from(8, "b")(n)}[n == 6] }, "sorry, no access. tip: b", "", 0},
		"the page is not a refusal": {always("a"), "hello, my secret. tip: a", "?", 0},
	} {
		for _, where := range []string{"visitor", "Refusals"} {
			asked := 0
			text := func() (string, bool) {
				tip := tt.tip(asked)
				asked++
				return "sorry, no access. tip: " + tip, tip != ""
			}
			a := &tiny{docs: map[string]string{}}
			a.HandleFunc("GET /me", func(w http.ResponseWriter, r *http.Request) {
				switch {
				case who(r) != "":
					_, _ = fmt.Fprintf(w, "I am %s!", who(r))
				case where == "Refusals":
					w.WriteHeader(http.StatusUnauthorized)
				default:
					s, ok := text()
					if !ok {
						w.WriteHeader(http.StatusTooManyRequests)
						return
					}
					_, _ = io.WriteString(w, s)
				}
			})
			a.HandleFunc("GET /admin", rootOnly(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, tt.page) }))
			s := a.spec()
			s.Rules["GET /admin"] = access.Roles("admin")
			if where == "Refusals" {
				s.Refusals = func(string) []Refusal {
					if s, ok := text(); ok {
						return []Refusal{{Body: "another page"}, {Body: s}}
					}
					return nil
				}
			}
			if r := check(s); idsOf(r) != tt.want {
				t.Errorf("%s, %s: want %q, got:\n%s", name, where, tt.want, r)
			}
		}
	}
}

// How many more answers are taken, and that they are kept.
func TestOnlyByChance(t *testing.T) {
	page := func(s string) outcome {
		return outcome{exchange: exchange{status: 200, header: http.Header{}, body: s}}
	}
	group := []outcome{page("no a b"), page("no a b"), page("no a b")}
	for name, tt := range map[string]struct {
		out   outcome
		more  []string // and then the last one again
		want  bool
		asked int
	}{
		"the first shows it":      {page("no x b"), []string{"no x b"}, true, 1},
		"one after the other":     {page("no x y"), []string{"no x b", "no a b", "no a y"}, true, 3},
		"nothing changes":         {page("no x b"), []string{"no a b"}, false, surely},
		"only another place does": {page("no x b"), []string{"no a c"}, false, surely},
		"it changes, but not so":  {page("no x b"), []string{"no a b", "no c b"}, false, 2 * surely},
		"another length":          {page("no x"), []string{"no x"}, false, 0},
		"another status":          {outcome{exchange: exchange{status: 201, header: http.Header{}, body: "no x b"}}, []string{"no x b"}, false, 0},
		"no place is open":        {page("no a b"), []string{"no a b"}, false, 0},
		"others have more words":  {page("no x b"), []string{"no x b c", "no x b"}, true, 2},
	} {
		asked := 0
		got := onlyByChance(tt.out, group, func(n int) outcome {
			asked = max(asked, n+1)
			return page(tt.more[min(n, len(tt.more)-1)])
		})
		if got != tt.want || asked != tt.asked {
			t.Errorf("%s: got %v after %d, want %v after %d", name, got, asked, tt.want, tt.asked)
		}
	}

	if onlyByChance(page("no x b"), group, func(int) outcome {
		return outcome{exchange: exchange{status: 500, header: http.Header{}, body: "no x b"}}
	}) {
		t.Error("an error is no sample of the page")
	}

	visits := 0
	a := &tiny{docs: map[string]string{}}
	a.HandleFunc("GET /me", func(w http.ResponseWriter, r *http.Request) {
		if who(r) == "" {
			visits++
			_, _ = io.WriteString(w, "sorry, no access")
			return
		}
		_, _ = fmt.Fprintf(w, "I am %s!", who(r))
	})
	run := func(routes int) int {
		visits = 0
		s := a.spec()
		for _, p := range slices.Sorted(slices.Values([]string{"GET /a", "GET /b", "GET /c"}))[:routes] {
			s.Rules[p] = access.Roles("admin")
		}
		check(s)
		return visits
	}
	for _, p := range []string{"GET /a", "GET /b", "GET /c"} {
		a.HandleFunc(p, rootOnly(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "hello, my secret") }))
	}
	// Each answer that is judged also takes one sample of its own. The others are taken once.
	one, two, three := run(1), run(2), run(3)
	if one < surely || two-one >= surely || three-two != two-one {
		t.Errorf("the visitor was asked %d, %d and %d times", one, two, three)
	}
}
