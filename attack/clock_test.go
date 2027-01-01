package attack

import (
	"cmp"
	"crypto/rand"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/gohardenx/access"
)

const publishDoc = "POST " + spaceDoc + "/publish"

// clocked is an application whose pages show the time, in steps. The time is its own: each request
// takes as long as the test says, and so does a pause. So each run is the same.
type clocked struct {
	step, takes  time.Duration
	login, write time.Duration // LoginCheck and a write take so much longer
	hole         string
	now          time.Duration
	public       map[string]bool
	amount       map[string]int
	votes        int
	joined       map[string]bool // who has done it once
	newest       int             // if not 0, only so many of the newest documents can be read
	reads        int             // if not 0, a document can be read only so often
	read         map[string]int
	text         func(c *clocked, key string) string
}

// the time that Windows shows
const windowsStep = 15625 * time.Microsecond

func (c *clocked) time() string {
	return time.Unix(0, 0).UTC().Add(c.now.Truncate(c.step)).Format("15:04:05.000000")
}

func (c *clocked) spec(t *testing.T) Spec {
	was := sleep
	t.Cleanup(func() { sleep = was })
	sleep = func(d time.Duration) { c.now += d }
	c.public, c.amount, c.joined, c.read = map[string]bool{}, map[string]int{}, map[string]bool{}, map[string]int{}
	a := newTiny()
	a.HandleFunc("GET "+spaceDoc, a.in(func(w http.ResponseWriter, r *http.Request) {
		key := r.PathValue("space") + "/" + r.PathValue("n")
		text, ok := a.docs[key]
		n, _ := strconv.Atoi(r.PathValue("n"))
		c.read[key]++
		if !ok || who(r) != r.PathValue("space") || c.newest > 0 && a.n-n >= c.newest || c.reads > 0 && c.read[key] > c.reads {
			http.NotFound(w, r)
			return
		}
		more := ""
		if c.text != nil {
			more = c.text(c, key)
		}
		_, _ = fmt.Fprintf(w, "%s, %t%s, seen at %s", text, c.public[key], more, c.time())
	}))
	a.HandleFunc(publishDoc, a.in(func(w http.ResponseWriter, r *http.Request) {
		key := r.PathValue("space") + "/" + r.PathValue("n")
		origin := r.Header.Get("Origin")
		_, ok := a.docs[key]
		mine := who(r) == r.PathValue("space")
		switch {
		case ok && !mine && c.hole == "amount":
			c.amount[key] = 20
		case ok && !mine && c.hole == "votes":
			c.votes++
		case ok && !mine && c.hole == "add":
			c.amount[key]++
		case ok && !mine && c.hole == "mostly": // not each time
			if c.votes++; c.votes%4 != 0 {
				c.amount[key]++
			}
		case ok && !mine && c.hole == "lines": // not always the same number
			c.votes++
			c.amount[key] = 1 + c.votes%3
		case ok && !mine && c.hole == "once" && !c.joined[who(r)]:
			c.joined[who(r)], c.amount[key] = true, 20
		}
		site := origin == "" || origin == "http://localhost" || c.hole == "site" || c.hole == "subdomain" && strings.Contains(origin, "localhost")
		if !ok || !mine || !site {
			http.NotFound(w, r)
			return
		}
		c.public[key] = true
	}))
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.now += c.takes
		switch {
		case r.URL.Path == "/me":
			c.now += c.login
		case r.Method != http.MethodGet:
			c.now += c.write
		}
		if name := r.Header.Get("X-HTTP-Method-Override"); name != "" && c.hole == "method" && r.Method == http.MethodGet {
			parts := strings.Split(r.URL.Path, "/")
			c.public[parts[2]+"/"+parts[4]] = true // before any check
		}
		a.ServeHTTP(w, r)
	})
	s := a.spec()
	s.Actors, s.Routes = s.Actors[:2], []string{"GET /me", publishDoc}
	s.Rules = access.Rules{"GET /me": access.SignedIn, publishDoc: access.Owner("doc")}
	return withLogin(s, h, "cookie")
}

// keepsTime has times of requests with which the clock moves on in every round with an attack, and in
// no other one. Without the control in confirmChange, each gives a false finding with this ID. The
// first one also gives GHX-ACCESS-04 and GHX-ACCESS-05.
var keepsTime = map[string]clocked{
	crossSiteWrite: {takes: 1500 * time.Microsecond, login: 1000 * time.Microsecond, write: 3500 * time.Microsecond},
	subdomainWrite: {takes: 1500 * time.Microsecond, login: 1000 * time.Microsecond, write: 3250 * time.Microsecond},
	otherMethod:    {takes: 2100 * time.Microsecond, login: 500 * time.Microsecond, write: 1250 * time.Microsecond},
}

// times returns the times above and others, with these for how much longer LoginCheck and a write take.
func times(more ...[2]int) []clocked {
	out := slices.Collect(maps.Values(keepsTime))
	for takes := 1500; takes <= 2700; takes += 200 {
		for _, m := range more {
			us := time.Microsecond
			out = append(out, clocked{takes: time.Duration(takes) * us, login: time.Duration(m[0]) * us, write: time.Duration(m[1]) * us})
		}
	}
	return out
}

func (c clocked) String() string {
	return fmt.Sprintf("steps of %v, requests of %v, LoginCheck +%v, writes +%v, %q", c.step, c.takes, c.login, c.write, c.hole)
}

// The clock is in time with the requests, and that is no attack.
func TestClockInTimeWithAttack(t *testing.T) {
	for id, c := range keepsTime {
		c.step = windowsStep
		if r := check(c.spec(t)); !r.green() {
			t.Errorf("%s, %v: want green, got:\n%s", id, c, r)
		}
	}
	for _, step := range []time.Duration{time.Microsecond, time.Millisecond, 10 * time.Millisecond, windowsStep, 100 * time.Millisecond, time.Second} {
		for _, c := range times([2]int{0, 0}, [2]int{1000, 4000}) {
			c.step = step
			if r := check(c.spec(t)); !r.green() {
				t.Errorf("%v: want green, got:\n%s", c, r)
			}
		}
	}
}

// The same clock hides no attack, also if that changes only a number.
func TestClockHidesNoAttack(t *testing.T) {
	number := func(what string, value func(c *clocked, key string) int) func(*clocked, string) string {
		return func(c *clocked, key string) string { return fmt.Sprintf(", %s %d", what, value(c, key)) }
	}
	amount := number("amount", func(c *clocked, key string) int { return 10 + c.amount[key]/2 })
	votes := number("votes", func(c *clocked, _ string) int { return 10 + c.votes })
	for hole, tt := range map[string]struct {
		text func(*clocked, string) string
		id   string
	}{
		"site":      {nil, crossSiteWrite},
		"subdomain": {nil, subdomainWrite},
		"method":    {nil, otherMethod},
		"amount":    {amount, foreignObject}, // 10 becomes 20
		"votes":     {votes, foreignObject},  // one counter for all objects
		"once":      {amount, ""},            // only the first time, so nobody can be sure
	} {
		for _, step := range []time.Duration{windowsStep, time.Second} {
			some := times([2]int{1000, 4000})
			if step != windowsStep {
				some = some[len(some)-2:]
			}
			for _, c := range some {
				c.step, c.hole, c.text = step, hole, tt.text
				r := check(c.spec(t))
				if tt.id == "" && (r.green() || r.count(broken) > 0) || tt.id != "" && !strings.Contains(r.String(), "BROKEN  "+tt.id) {
					t.Fatalf("%v: want %q, got:\n%s", c, tt.id, r)
				}
			}
		}
	}
}

// A clock whose steps are longer than lookPause can also be in time with slow requests. Nobody can be
// sure then, but it is no finding. If it only moves on now and then, the result is green.
func TestSlowClock(t *testing.T) {
	for id, c := range keepsTime {
		c.step, c.takes, c.login, c.write = 10*windowsStep, 10*c.takes, 10*c.login, 10*c.write
		if r := check(c.spec(t)); r.count(broken) > 0 {
			t.Errorf("%s, %v: false alarm:\n%s", id, c, r)
		}
	}
	unknown, all := 0, times([2]int{0, 0}, [2]int{0, 2000}, [2]int{0, 4000}, [2]int{1500, 0}, [2]int{1500, 2000}, [2]int{1500, 4000}, [2]int{3000, 0}, [2]int{3000, 2000}, [2]int{3000, 4000})
	for _, c := range all {
		c.step = 60 * time.Millisecond
		r := check(c.spec(t))
		if r.count(broken) > 0 {
			t.Errorf("%v: false alarm:\n%s", c, r)
		}
		unknown += min(1, r.count(inconclusive))

		// The number stands in the same word as the time, so that the word also changes by itself.
		c.hole, c.text = "amount", func(c *clocked, key string) string { return fmt.Sprintf(", %s-%d", c.time(), 10+c.amount[key]/2) }
		if r := check(c.spec(t)); r.green() {
			t.Errorf("%v: green, although the attack changed the number next to the time:\n%s", c, r)
		}
	}
	if unknown > len(all)/10 {
		t.Errorf("%d of %d are inconclusive, although the clock seldom moves on", unknown, len(all))
	}
}

// The time stands in one word with what the attack changes. So the word also changes by itself, with a
// fast clock at every look.
func TestClockInWords(t *testing.T) {
	forms := map[string]func(c *clocked, amount int) string{
		"number first":  func(c *clocked, n int) string { return fmt.Sprintf("%d-%d", n, c.now.Truncate(c.step)) },
		"number last":   func(c *clocked, n int) string { return fmt.Sprintf("%d/%d", c.now.Truncate(c.step), n) },
		"no sign":       func(c *clocked, n int) string { return fmt.Sprintf("v%dt%d", n, c.now.Truncate(c.step)) },
		"in a path":     func(c *clocked, n int) string { return fmt.Sprintf("/pay/%d/%d", n, c.now.Truncate(c.step)) },
		"with a token":  func(c *clocked, n int) string { return fmt.Sprintf("%d-%d-%s", n, c.now.Truncate(c.step), rand.Text()) },
		"after a token": func(c *clocked, n int) string { return fmt.Sprintf("%s.%d.%d", rand.Text(), n, c.now.Truncate(c.step)) },
		"a word": func(c *clocked, n int) string {
			return fmt.Sprintf("%s-%d", map[bool]string{true: "open", false: "paid"}[n == 10], c.now.Truncate(c.step))
		},
	}
	for name, form := range forms {
		for _, step := range []time.Duration{time.Microsecond, windowsStep, 60 * time.Millisecond} {
			some := times([2]int{1000, 4000})[3:]
			if step == windowsStep {
				some = some[:1]
			} else {
				some = some[3:4] // with it, the slow clock is in time with the attack
			}
			for _, c := range some {
				c.step = step
				c.text = func(c *clocked, key string) string { return ", " + form(c, 10+c.amount[key]) }
				if r := check(c.spec(t)); r.count(broken) > 0 || step != 60*time.Millisecond && !r.green() {
					t.Errorf("%s, %v: false alarm:\n%s", name, c, r)
				}
				for _, hole := range []string{"amount", "add"} {
					c.hole = hole
					if r := check(c.spec(t)); !strings.Contains(r.String(), "BROKEN  "+foreignObject) {
						t.Errorf("%s, %v: the change is not found:\n%s", name, c, r)
					}
				}
			}
		}
	}
}

// Only the newest documents can be read, so the first one is gone when the page is looked at without
// an attack.
func TestClockAndNewestOnly(t *testing.T) {
	glued := func(c *clocked, key string) string { return fmt.Sprintf(", %d-%d", 10+c.amount[key], c.now) }
	for _, c := range times([2]int{1000, 4000}) {
		c.step, c.newest = windowsStep, 4
		if r := check(c.spec(t)); !r.green() {
			t.Errorf("%v: want green, got:\n%s", c, r)
		}
		c.hole, c.text = "add", glued
		if r := check(c.spec(t)); !strings.Contains(r.String(), "BROKEN  "+foreignObject) {
			t.Errorf("%v: the change is not found:\n%s", c, r)
		}
		// Nobody can look for long enough to know what is the clock. That is not green.
		c.newest, c.reads = 0, 6
		if r := check(c.spec(t)); r.green() {
			t.Errorf("%v: green, although nobody could look for long enough:\n%s", c, r)
		}
	}
}

// The clock moves on once a second, so it explains little.
func TestClockExplainsLittle(t *testing.T) {
	for _, c := range times([2]int{1000, 4000}) {
		c.step, c.hole = time.Second, "lines"
		c.text = func(c *clocked, key string) string { return strings.Repeat(", a line", c.amount[key]) }
		if r := check(c.spec(t)); !strings.Contains(r.String(), "BROKEN  "+foreignObject) {
			t.Errorf("%v: the lines are not found:\n%s", c, r)
		}
		c.hole = "mostly"
		c.text = func(c *clocked, key string) string {
			return fmt.Sprintf(", %d-%d", c.amount[key], c.now.Truncate(c.step))
		}
		if r := check(c.spec(t)); r.green() {
			t.Errorf("%v: green, although most attacks changed the number next to the time:\n%s", c, r)
		}
	}
}

// The clock and the number stand in one word. The number changes with the first attacks only, by
// chance. Two rounds are no evidence.
func TestClockAndTwoRounds(t *testing.T) {
	defer func(d time.Duration) { lookPause = d }(lookPause)
	lookPause = 0 // this clock counts looks
	a := newTiny()
	looks, tries, votes := 0, 0, 0
	a.HandleFunc("GET "+spaceDoc, a.in(func(w http.ResponseWriter, r *http.Request) {
		text, ok := a.docs[r.PathValue("space")+"/"+r.PathValue("n")]
		if !ok || who(r) != r.PathValue("space") {
			http.NotFound(w, r)
			return
		}
		looks++
		_, _ = fmt.Fprintf(w, "%s %d-%d", text, votes, 1700000000+looks)
	}))
	a.HandleFunc(publishDoc, a.in(func(w http.ResponseWriter, r *http.Request) {
		if who(r) == r.PathValue("space") {
			_, _ = io.WriteString(w, "published")
			return
		}
		if tries++; tries <= 3 {
			votes++
		}
		http.NotFound(w, r)
	}))
	s := a.spec()
	s.Actors, s.Routes = s.Actors[:2], []string{"GET /me", publishDoc}
	s.Rules = access.Rules{"GET /me": access.SignedIn, publishDoc: access.Owner("doc")}
	s.Requests[publishDoc] = Request{Shows: "published"}
	if r := check(s); r.count(broken) > 0 {
		t.Errorf("a finding after two rounds:\n%s", r)
	}
	if tries < 5 {
		t.Errorf("only %d attacks were tried", tries)
	}
}

// A list shows every document, and in one word with each its number and the time.
func TestClockInGrowingList(t *testing.T) {
	defer func(d time.Duration) { lookPause = d }(lookPause)
	lookPause = 0 // this clock counts looks
	for run := range 4 {
		open, newestFirst := run%2 == 1, run/2 == 1
		a := newTiny()
		looks, amount := 0, map[string]int{}
		list := "GET /spaces/{space}/docs"
		a.HandleFunc(list, a.in(func(w http.ResponseWriter, r *http.Request) {
			if who(r) != r.PathValue("space") {
				http.NotFound(w, r)
				return
			}
			looks++
			_, _ = io.WriteString(w, "All documents:")
			for i := range a.n {
				n := i + 1
				if newestFirst {
					n = a.n - i
				}
				key := fmt.Sprintf("%s/%d", who(r), n)
				if text, ok := a.docs[key]; ok {
					_, _ = fmt.Fprintf(w, " <p>%s %d-%d</p>", text, 10+amount[key], 1700000000+looks)
				}
			}
		}))
		pay := "POST " + spaceDoc + "/pay"
		a.HandleFunc(pay, a.in(func(w http.ResponseWriter, r *http.Request) {
			key := r.PathValue("space") + "/" + r.PathValue("n")
			if _, ok := a.docs[key]; ok && (open || who(r) == r.PathValue("space")) {
				amount[key] += 10
			}
			if who(r) != r.PathValue("space") {
				http.NotFound(w, r)
				return
			}
			_, _ = io.WriteString(w, "paid")
		}))
		s := a.spec()
		o := s.Objects["doc"]
		o.Read = list
		s.Objects["doc"] = o
		s.Actors, s.Routes = s.Actors[:2], []string{"GET /me", pay}
		s.Rules = access.Rules{"GET /me": access.SignedIn, pay: access.Owner("doc")}
		s.Requests[pay] = Request{Shows: "paid"}
		// Without a hole, nobody can be sure, because the words of a growing list cannot be paired.
		if r := check(s); open != strings.Contains(r.String(), "BROKEN  "+foreignObject) || open != (r.count(broken) > 0) {
			t.Errorf("open: %t, the newest first: %t, got:\n%s", open, newestFirst, r)
		}
	}
}

// A counter of views is accepted, but not a word that changes next to the time.
func TestClockAndViews(t *testing.T) {
	for hole, want := range map[string]string{"": "", "views": "", "state": getWrites} {
		a := newTiny()
		looks, views, state := 0, 0, map[string]string{}
		a.HandleFunc("GET "+spaceDoc, a.in(func(w http.ResponseWriter, r *http.Request) {
			text, ok := a.docs[r.PathValue("space")+"/"+r.PathValue("n")]
			if !ok || who(r) != r.PathValue("space") {
				http.NotFound(w, r)
				return
			}
			looks++
			_, _ = fmt.Fprintf(w, "%s %s-%d-%d", text, cmp.Or(state[r.PathValue("n")], "open"), views, 1700000000+looks)
		}))
		view := "GET " + spaceDoc + "/view"
		a.HandleFunc(view, a.in(func(w http.ResponseWriter, r *http.Request) {
			text, ok := a.docs[r.PathValue("space")+"/"+r.PathValue("n")]
			if !ok || who(r) != r.PathValue("space") {
				http.NotFound(w, r)
				return
			}
			switch hole {
			case "views":
				views++
			case "state":
				state[r.PathValue("n")] = "paid"
			}
			_, _ = io.WriteString(w, text)
		}))
		s := a.spec()
		s.Actors, s.Routes = s.Actors[:2], []string{"GET /me", view}
		s.Rules = access.Rules{"GET /me": access.SignedIn, view: access.Owner("doc")}
		s.Requests[view] = Request{CountsViews: true}
		if r := check(s); (want == "") != r.green() || !strings.Contains(r.String(), want) {
			t.Errorf("%q: want %q, got:\n%s", hole, want, r)
		}
	}
}

// Where nothing on the page looks like a clock, nobody waits for one.
func TestNoWaitWithoutClock(t *testing.T) {
	defer func(f func(time.Duration)) { sleep = f }(sleep)
	waited := 0
	sleep = func(time.Duration) { waited++ }
	_, s := withPublish(false, func() string { return "" }) // publishing adds a word
	if wantGreen(t, s); waited > 0 {
		t.Errorf("waited %d times", waited)
	}
}

// edges are moments when more than the seconds of a clock changes, in the forms that applications show.
var edges = map[string]struct {
	format string
	at     time.Time
}{
	"minute":       {time.RFC3339Nano, time.Date(2026, 12, 31, 14, 28, 0, 0, time.UTC)},
	"hour":         {time.RFC3339Nano, time.Date(2026, 12, 31, 15, 0, 0, 0, time.UTC)},
	"year":         {time.RFC3339Nano, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)},
	"no date":      {"15:04:05.000000", time.Date(2026, 12, 31, 14, 28, 0, 0, time.UTC)},
	"in words":     {"Jan 2, 2006 3:04:05.000000 PM", time.Date(2026, 12, 31, 13, 0, 0, 0, time.UTC)},
	"seconds only": {time.RFC3339, time.Date(2026, 12, 31, 14, 28, 0, 0, time.UTC)},
	"RFC 1123":     {time.RFC1123, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)},
}

const clockStep = 137_003 * time.Nanosecond

// When a minute begins, the minute changes once and not again. That is still the clock, and an attack at
// that moment is still found.
func TestClockNextMinute(t *testing.T) {
	defer func(f func(time.Duration)) { sleep = f }(sleep)
	for name, tt := range edges {
		for before := 1; before <= 15; before++ {
			for _, late := range []bool{false, true} {
				now := tt.at.Add(-time.Duration(before) * clockStep)
				sleep = func(d time.Duration) { now = now.Add(d) }
				_, s := withPublish(late, func() string {
					now = now.Add(clockStep)
					return now.Format(tt.format)
				})
				r := check(s)
				if !late && !r.green() || late && !strings.Contains(r.String(), "BROKEN  "+foreignObject) {
					t.Errorf("%s, %d looks before it, attack works: %t, got:\n%s", name, before, late, r)
				}
			}
		}
	}
}

// An attack that works once per account changes a time or a number next to a clock. The clock does not
// explain that.
func TestClockNextMinuteHidesNoAttack(t *testing.T) {
	defer func(f func(time.Duration)) { sleep = f }(sleep)
	for name, format := range map[string]string{"a stored time": time.RFC3339Nano, "a stored minute": "15:04", "a number": "4"} {
		for before := 1; before <= 15; before++ {
			for _, attacked := range []bool{false, true} {
				now := edges["minute"].at.Add(-time.Duration(before) * clockStep)
				sleep = func(d time.Duration) { now = now.Add(d) }
				stored := now.Add(-time.Hour - time.Minute)
				_, s := withPublish(false, func() string {
					now = now.Add(clockStep)
					return now.Format("15:04:05.000000") + " seen " + stored.Format(format)
				})
				inner := s.Target.do
				s.Target.do = func(r *http.Request) exchange {
					foreign := strings.HasSuffix(r.URL.Path, "/publish") && !strings.Contains(r.URL.Path, "/"+r.Header.Get("X-User")+"/")
					if attacked && foreign && r.Method == http.MethodPost {
						attacked, stored = false, now
					}
					return inner(r)
				}
				want := !attacked
				if r := check(s); r.green() != want {
					t.Errorf("%s, %d looks before the minute: green %t, want %t:\n%s", name, before, !want, want, r)
				}
			}
		}
	}
}

// The whole time is one thing, and what stands next to it is not part of it.
func TestTimeIn(t *testing.T) {
	for _, tt := range []struct{ before, time, after string }{
		{"at ", "2026-12-31T14:28:07.123456", "Z by 28"},
		{"at ", "Thu, 31 Dec 2026 14:28:07", " GMT by 28"},
		{"at ", "Dec 31, 2026 2:28:07 PM", " by 28"},
		{"at ", "31.12.2026 14:28", " by 28"},
		{"28 votes, ", "14:28:07", " by 28"},
		{"28 votes in 2026", "", " at 14h28"},
	} {
		text := tt.before + tt.time + tt.after
		pieces, at := rawPieces(outcome{exchange: exchange{body: text}}), 0
		joined := strings.Join(pieces, "")
		first := strings.Index(joined, text)
		for i, p := range pieces {
			inside := tt.time != "" && at >= first+len(tt.before) && at < first+len(tt.before)+len(tt.time)
			from, to := timeIn(pieces, i)
			if got := strings.Join(pieces[from:to], ""); inside && !strings.HasPrefix(got, tt.time) || !inside && got != "" {
				t.Errorf("%q: piece %q belongs to %q", text, p, got)
			}
			at += len(p)
		}
	}
}
