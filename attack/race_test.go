package attack

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/synt0x-lab/gohardenx/access"
)

const buying = "POST /events/{id}/tickets"

// ticketApp sells tickets. Without a lock, there is time between the look at the seats and the sale.
type ticketApp struct {
	*tiny
	mu     sync.Mutex
	seats  int // of each event
	sold   map[string][]string
	lock   bool
	gap    time.Duration
	events int

	before func(n int, w http.ResponseWriter, r *http.Request) bool // whether the n-th request on an event goes on
	full   func(w http.ResponseWriter, r *http.Request)
	asked  map[string]int // requests on each event, and those of each user on it
	trace  *Trace
}

func newTicketApp(lock bool) *ticketApp {
	a := &ticketApp{tiny: newTiny(), seats: 1, sold: map[string][]string{}, lock: lock, gap: 2 * time.Millisecond, asked: map[string]int{}}
	a.full = func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "sold out", http.StatusConflict) }
	a.HandleFunc(buying, a.in(a.buy))
	return a
}

func (a *ticketApp) buy(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	a.mu.Lock()
	a.asked[id]++
	a.asked[id+" "+who(r)]++
	n := a.asked[id]
	a.mu.Unlock()
	if a.before != nil && !a.before(n, w, r) {
		return
	}
	_, _ = io.ReadAll(r.Body)
	a.mu.Lock()
	left := a.seats - len(a.sold[id])
	if !a.lock {
		a.mu.Unlock()
		a.trace.Ran("lock")
		time.Sleep(a.gap)
		a.mu.Lock()
	}
	defer a.mu.Unlock()
	if left <= 0 && id != "open" {
		a.full(w, r)
		return
	}
	a.sold[id] = append(a.sold[id], who(r))
	w.WriteHeader(http.StatusCreated)
	_, _ = io.WriteString(w, "your ticket")
}

func (a *ticketApp) event() (Params, Body, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events++
	return Params{"id": fmt.Sprint("e", a.events)}, Body{}, nil
}

func (a *ticketApp) count(p Params) (int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.sold[p["id"]]), nil
}

func (a *ticketApp) spec() Spec {
	s := a.tiny.spec()
	s.Rules[buying] = access.SignedIn
	s.Requests[buying] = Request{Params: Params{"id": "open"}, Body: Form(url.Values{"seat": {"any"}}), Shows: "your ticket"}
	s.Races = []Race{{Route: buying, Actors: []string{"anna", "ben"}, Most: 1, New: a.event, Count: a.count}}
	s.Trace = a.trace
	return s
}

func raceFindings(r *report) []*finding {
	return slices.DeleteFunc(slices.Clone(r.findings), func(f *finding) bool { return f.id != limitOverrun })
}

func TestRace(t *testing.T) {
	a := newTicketApp(false)
	r := check(a.spec())
	found := raceFindings(r)
	if len(found) != 1 || len(r.findings) != 1 {
		t.Fatalf("want one finding:\n%s", r)
	}
	f := found[0]
	if f.route != buying || f.evidence != "more than 1 took effect, when 20 requests came at the same moment" || !slices.Equal(f.actors, []string{"anna", "ben"}) {
		t.Errorf("got %+v", f)
	}
	if !strings.Contains(r.String(), "in round 1. The answers were 201: ") || len(r.raceHeld) > 0 {
		t.Errorf("the numbers are missing:\n%s", r)
	}
	if a.events != 3 { // one for each actor alone, and the round that found it
		t.Errorf("%d limits", a.events)
	}
	// Both take their turns.
	if all, anna, ben := a.asked["e3"], a.asked["e3 anna"], a.asked["e3 ben"]; all != raceRequests || anna != ben {
		t.Errorf("%d requests at once, %d of anna and %d of ben", all, anna, ben)
	}

	a = newTicketApp(true)
	r = check(a.spec())
	if !r.green() || !slices.Equal(r.raceHeld, []string{buying + ", at most 1"}) ||
		!strings.Contains(r.String(), "\nTen rounds of 20 requests at the same moment did not get past the limit. If there is\nless time between the check and the write, it can still happen:\n  "+buying+", at most 1\n") {
		t.Errorf("a shop with a lock:\n%s", r)
	}
	if a.events != 2+raceRounds {
		t.Errorf("%d limits", a.events)
	}
	// The ordinary attacks say the same as without the race.
	plain := newTicketApp(true).spec()
	plain.Races = nil
	if without := check(plain); without.held+1 != r.held || slices.Contains(r.notTried, limitOverrun) || !slices.Contains(without.notTried, limitOverrun) {
		t.Errorf("%d checks, and %d without the race", r.held, without.held)
	}
}

// The rule of the route is still attacked, whatever the race says.
func TestRaceLeavesRule(t *testing.T) {
	a := newTicketApp(true)
	s := a.spec()
	s.Rules[buying] = access.Roles("admin")
	s.Races[0].Actors = []string{"root"}
	r := check(s)
	if !slices.ContainsFunc(r.findings, func(f *finding) bool { return f.id == roleMissing }) && r.count(inconclusive) == 0 {
		t.Errorf("anna may buy, and only the admin should:\n%s", r)
	}
	if len(r.raceHeld) != 1 {
		t.Errorf("the race did not run:\n%s", r)
	}
}

// A limit for more than one, and a broken one where only few get through.
func TestRaceMost(t *testing.T) {
	a := newTicketApp(true)
	a.seats = 3
	s := a.spec()
	s.Races[0].Most = 3
	if r := check(s); !r.green() || !slices.Equal(r.raceHeld, []string{buying + ", at most 3"}) {
		t.Errorf("three seats:\n%s", r)
	}
	a = newTicketApp(true)
	a.seats = 4
	s = a.spec()
	s.Races[0].Most = 3
	if f := raceFindings(check(s)); len(f) != 1 || !strings.Contains(f[0].evidence, "more than 3 took effect") {
		t.Errorf("one more than allowed: %+v", f)
	}
}

// Two limits on one route are two findings, and one Exception does not accept both.
func TestRacesOfOneRoute(t *testing.T) {
	a := newTicketApp(false)
	s := a.spec()
	s.Races = append(s.Races, s.Races[0], s.Races[0])
	s.Races[2].Most = 2
	s.Exceptions = []Exception{{Route: buying, ID: limitOverrun, Actors: []string{"anna", "ben"}, Reason: "x", Until: "2999-01-01",
		Evidence: "more than 1 took effect, when 20 requests came at the same moment"}}
	s.Exceptions[0].Until = today().AddDate(0, 1, 0).Format(time.DateOnly)
	r := check(s)
	if f := raceFindings(r); len(f) != 2 || len(r.accepted) != 1 || !strings.HasPrefix(f[0].evidence, "more than 1 took effect of the limit with number 2 in Races, ") ||
		!strings.HasPrefix(f[1].evidence, "more than 2 took effect, ") {
		t.Errorf("want two and an accepted one:\n%s", r)
	}
}

// What makes green impossible: nothing shows that the limit was asked at the same moment.
func TestRaceInconclusive(t *testing.T) {
	status := func(code int, from int) func(*ticketApp, *Spec) {
		return func(a *ticketApp, _ *Spec) {
			a.before = func(n int, w http.ResponseWriter, _ *http.Request) bool {
				if n >= from && a.events > 2 {
					w.WriteHeader(code)
					return false
				}
				return true
			}
		}
	}
	const few = "too few rounds of requests at the same moment say something"
	for name, tt := range map[string]struct {
		change func(*ticketApp, *Spec)
		title  string
		reason string
	}{
		"all but one get 500": {status(500, 2), few, "0 of 11 did, and 10 are needed"},
		"all get 500":         {status(500, 1), few, "All answers were 500: 220."},
		"all but one get 429": {status(429, 2), few, "429: 209, 201: 11."},
		"all but one get 401": {status(401, 2), few, "401: 209, 201: 11."},
		"all but one get 408": {status(408, 2), few, "408: 209"},
		"all but one get 425": {status(425, 2), few, "425: 209"},
		"a panic": {func(a *ticketApp, _ *Spec) {
			a.before = func(n int, _ http.ResponseWriter, _ *http.Request) bool { return n == 1 || panicking() }
		}, few, "500: 209"},
		"sent to the login": {func(a *ticketApp, s *Spec) {
			a.full = func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/login", http.StatusSeeOther) }
			s.Target = Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if who(r) == "" {
					a.full(w, r)
					return
				}
				a.ServeHTTP(w, r)
			}))
		}, few, "303: 209, 201: 11."},
		"the limit is never reached": {func(a *ticketApp, s *Spec) { a.seats, s.Races[0].Most = 1, 2 }, few, "0 of 11 did"},
		"one alone has no effect":    {func(a *ticketApp, _ *Spec) { a.seats = 0 }, "one request alone took no effect", "Count said 0 after it"},
		"one alone counts twice": {func(a *ticketApp, s *Spec) {
			s.Races[0].Count = func(p Params) (int, error) { n, err := a.count(p); return 2 * n, err }
		}, "one request alone counts more than once", "Count said 2 after it"},
		"the same limit": {func(a *ticketApp, s *Spec) {
			s.Races[0].New = func() (Params, Body, error) { return Params{"id": "one"}, Body{}, nil }
		}, "New in Races returned the same limit twice", "create a new limit each time"},
		"the same limit later": {func(a *ticketApp, s *Spec) {
			s.Races[0].New = func() (Params, Body, error) {
				p, b, err := a.event()
				p["id"] = fmt.Sprint("x", min(a.events, 6))
				return p, b, err
			}
		}, "New in Races returned the same limit twice", "create a new limit each time"},
		"a used limit": {func(a *ticketApp, s *Spec) {
			s.Races[0].Count = func(p Params) (int, error) { n, err := a.count(p); return n + 1, err }
		}, "a fresh limit in Races was used before", "Count said 1 before any request"},
		"New fails": {func(_ *ticketApp, s *Spec) {
			s.Races[0].New = func() (Params, Body, error) { return nil, Body{}, errors.New("hunter2") }
		}, "no fresh limit could be created", "New in Races returned an error of type *errors.errorString"},
		"New panics": {func(_ *ticketApp, s *Spec) {
			s.Races[0].New = func() (Params, Body, error) { panic("hunter2") }
		}, "no fresh limit could be created", "New in Races panicked with a string"},
		"Count fails": {func(_ *ticketApp, s *Spec) {
			s.Races[0].Count = func(Params) (int, error) { return 0, Printable("no table", errors.New("hunter2")) }
		}, "nobody knows how many requests took effect", "Count in Races returned an error: no table"},
		"Count fails after a round": {func(a *ticketApp, s *Spec) {
			s.Races[0].Count = func(p Params) (int, error) {
				n, err := a.count(p)
				if a.events > 2 && n > 0 {
					err = errors.New("hunter2")
				}
				return n, err
			}
		}, "nobody knows how many requests took effect", "Count in Races returned an error of type"},
		"Count panics": {func(_ *ticketApp, s *Spec) {
			s.Races[0].Count = func(Params) (int, error) { panic("hunter2") }
		}, "nobody knows how many requests took effect", "Count in Races panicked with a string"},
		"a body that cannot be built": {func(a *ticketApp, s *Spec) {
			s.Races[0].New = func() (Params, Body, error) { p, _, err := a.event(); return p, JSON(func() {}), err }
		}, "the request body cannot be built", "in New of Races"},
		"no id": {func(a *ticketApp, s *Spec) {
			s.Races[0].New = func() (Params, Body, error) {
				_, _, err := a.event()
				return Params{"no": fmt.Sprint(a.events)}, Body{}, err
			}
			q := s.Requests[buying]
			q.Params = nil
			s.Requests[buying] = q
			s.Rules[buying] = access.Nobody
		}, "nothing fills {id}", "return it from New in Races"},
		"an actor who cannot sign in": {func(_ *ticketApp, s *Spec) {
			login, n := s.Actors[1].Login, 0
			s.Actors[1].Login = func() (Auth, error) {
				if n++; n > 2 {
					return nil, errors.New("hunter2")
				}
				return login()
			}
		}, "ben could not sign in", "Login returned an error of type"},
	} {
		t.Run(name, func(t *testing.T) {
			a := newTicketApp(true)
			s := a.spec()
			tt.change(a, &s)
			r := check(s)
			if !slices.ContainsFunc(r.findings, func(f *finding) bool {
				return f.verdict == inconclusive && f.title == tt.title && strings.Contains(f.evidence, tt.reason)
			}) || len(r.raceHeld)+len(raceFindings(r)) > 0 || strings.Contains(r.String(), "hunter2") {
				t.Errorf("want %q with %q:\n%s", tt.title, tt.reason, r)
			}
		})
	}
}

func panicking() bool { panic("hunter2") }

// A limit that is broken is found, although most requests fail.
func TestRaceFoundAmongErrors(t *testing.T) {
	a := newTicketApp(false)
	a.before = func(n int, w http.ResponseWriter, _ *http.Request) bool {
		if n > 3 {
			w.WriteHeader(http.StatusInternalServerError)
		}
		return n <= 3
	}
	if f := raceFindings(check(a.spec())); len(f) != 1 {
		t.Errorf("got %v", f)
	}
}

// Some rounds may say nothing, if enough others do.
func TestRaceWithFewErrors(t *testing.T) {
	a := newTicketApp(true)
	a.before = func(n int, w http.ResponseWriter, r *http.Request) bool {
		if bad := strings.HasSuffix(r.PathValue("id"), "5"); bad && n > 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return false
		}
		return true
	}
	if r := check(a.spec()); !r.green() || a.events != 2+raceRounds+1 {
		t.Errorf("%d limits:\n%s", a.events, r)
	}
}

// The effect may come after the answer, for example from a queue.
func TestRaceLateEffect(t *testing.T) {
	a := newTicketApp(true)
	var late sync.WaitGroup
	a.full = func(_ http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if a.asked[id] != raceRequests || len(a.sold[id]) != 1 {
			return
		}
		late.Go(func() {
			time.Sleep(20 * time.Millisecond)
			a.mu.Lock()
			defer a.mu.Unlock()
			a.sold[id] = append(a.sold[id], "late")
		})
	}
	s := a.spec()
	r := check(s)
	late.Wait()
	if f := raceFindings(r); len(f) != 1 || !strings.Contains(f[0].aside, "Count said ") {
		t.Errorf("got:\n%s", r)
	}
}

// A round that says nothing by itself counts too, if its effects come late.
func TestRaceLateEffectAmongErrors(t *testing.T) {
	a := newTicketApp(true)
	var late sync.WaitGroup
	a.before = func(n int, w http.ResponseWriter, r *http.Request) bool {
		id := r.PathValue("id")
		if n == 1 || id != "e5" {
			return true
		}
		w.WriteHeader(http.StatusInternalServerError)
		if n == 2 {
			late.Go(func() {
				time.Sleep(20 * time.Millisecond)
				a.mu.Lock()
				defer a.mu.Unlock()
				a.sold[id] = append(a.sold[id], "late")
			})
		}
		return false
	}
	r := check(a.spec())
	late.Wait()
	if f := raceFindings(r); len(f) != 1 || !strings.HasPrefix(f[0].aside, "Count said 2 in round 3. ") {
		t.Errorf("got:\n%s", r)
	}
}

// All requests are in the application at the same moment, and none reads its body before.
func TestRaceTogether(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(4)) // with one, requests over a network may all come one after the other
	for name, target := range map[string]func(http.Handler) Target{
		"Handler": Handler,
		"Server":  func(h http.Handler) Target { return Server(&http.Server{Handler: h, ReadHeaderTimeout: time.Minute}) },
		"Loopback": func(h http.Handler) Target {
			server := httptest.NewServer(h)
			t.Cleanup(server.Close)
			return Loopback(server.URL)
		},
	} {
		a := newTicketApp(true)
		var mu sync.Mutex
		inside, most, arrived, atFirstRead := 0, 0, 0, 0
		s := a.spec()
		s.NotChecked = append(s.NotChecked, NotChecked{SlowClients, "not what this is about"})
		s.Target = target(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/events/e") && a.events > 2 {
				mu.Lock()
				inside++
				arrived++
				most = max(most, inside)
				mu.Unlock()
				defer func() {
					mu.Lock()
					inside--
					mu.Unlock()
				}()
				body, _ := io.ReadAll(r.Body)
				mu.Lock()
				if atFirstRead == 0 {
					atFirstRead = arrived
				}
				mu.Unlock()
				if string(body) != "seat=any" {
					t.Errorf("the body is %q", body)
				}
			}
			a.ServeHTTP(w, r)
		}))
		if r := check(s); !r.green() {
			t.Errorf("%s:\n%s", name, r)
		}
		if name == "Handler" && (most != raceRequests || atFirstRead != raceRequests) || most < 2 {
			t.Errorf("%s: %d at once, and %d had arrived when the first one read its body", name, most, atFirstRead)
		}
	}
}

// An application may take its lock before it reads the body. Then the others never arrive.
func TestRaceLockBeforeBody(t *testing.T) {
	a := newTicketApp(true)
	var lock sync.Mutex
	s := a.spec()
	s.Target = Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lock.Lock()
		defer lock.Unlock()
		a.ServeHTTP(w, r)
	}))
	done := make(chan *report, 1)
	go func() { done <- check(s) }()
	select {
	case r := <-done:
		if !r.green() {
			t.Errorf("got:\n%s", r)
		}
	case <-time.After(time.Minute):
		t.Fatal("the gate never opened")
	}
}

// formTokens gives CSRF tokens for one kind of form of a ticketApp.
type formTokens struct {
	page   string // where they are
	header string
	once   bool // good for one request
	keeps  int  // only the last ones of each user work
	status int  // of a refusal
}

func (f formTokens) spec(a *ticketApp, actors ...string) Spec {
	type token struct{ value, event string }
	tokens := map[string][]token{} // by user
	a.HandleFunc(f.page, a.in(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		defer a.mu.Unlock()
		t := append(tokens[who(r)], token{newMarker(), r.PathValue("id")})
		tokens[who(r)] = t[max(0, len(t)-f.keeps):]
		_, _ = fmt.Fprintf(w, `<input name="csrf" value="%s">`, t[len(t)-1].value)
	}))
	a.before = func(_ int, w http.ResponseWriter, r *http.Request) bool {
		value := r.PostFormValue("csrf")
		if f.header != "" {
			value = r.Header.Get(f.header)
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		mine := tokens[who(r)]
		at := slices.IndexFunc(mine, func(t token) bool { return t.value == value && (t.event == "" || t.event == r.PathValue("id")) })
		if at < 0 {
			w.WriteHeader(f.status)
			_, _ = io.WriteString(w, "this form is too old")
			return false
		}
		if f.once {
			tokens[who(r)] = slices.Delete(slices.Clone(mine), at, at+1)
		}
		return true
	}
	s := a.spec()
	s.Routes, s.Rules[f.page] = a.Routes(), access.SignedIn
	page := Request{Shows: "csrf"}
	if strings.Contains(f.page, "{id}") {
		page.Params = Params{"id": "open"} // the page of each new event is another one
	}
	s.Requests[f.page] = page
	q := s.Requests[buying]
	q.Token = Token{From: f.page, Field: "csrf", Header: f.header, FromFor: map[string]string{Anonymous: ""}}
	s.Requests[buying] = q
	s.Races[0].Actors = actors
	return s
}

// A request that is refused for its CSRF token never comes to the limit, whatever its status says.
func TestRaceWithToken(t *testing.T) {
	const many = 1 << 20
	both, one := []string{"anna", "ben"}, []string{"anna"}
	for name, f := range map[string]formTokens{
		"good for all":      {page: "GET /buy", keeps: many, status: 403},
		"only the last one": {page: "GET /buy", keeps: 1, status: 403},
		"in a header":       {page: "GET /buy", header: "X-Csrf", once: true, keeps: many, status: 403},
		"for one event":     {page: "GET /events/{id}/buy", keeps: many, status: 403},
		"once for an event": {page: "GET /events/{id}/buy", once: true, keeps: many, status: 403},
		"once, 400":         {page: "GET /buy", once: true, keeps: many, status: 400},
		"once, 403":         {page: "GET /buy", once: true, keeps: many, status: 403},
		"once, 409":         {page: "GET /buy", once: true, keeps: many, status: 409},
		"once, 419":         {page: "GET /buy", once: true, keeps: many, status: 419},
		"once, 422":         {page: "GET /buy", once: true, keeps: many, status: 422},
		"once, 200":         {page: "GET /buy", once: true, keeps: many, status: 200},
	} {
		for _, actors := range [][]string{one, both} {
			r := check(f.spec(newTicketApp(true), actors...))
			if r.count(broken) > 0 || !slices.Equal(r.raceHeld, []string{buying + ", at most 1"}) {
				t.Errorf("%s, %q, with a lock:\n%s", name, actors, r)
			}
			if r := check(f.spec(newTicketApp(false), actors...)); len(raceFindings(r)) != 1 {
				t.Errorf("%s, %q, without a lock:\n%s", name, actors, r)
			}
		}
	}

	// Only so many tokens work at a time. A round needs 20 of one actor, or 10 of each of two, and the page is
	// opened twice for each.
	for _, tt := range []struct {
		keeps  int
		actors []string
		enough bool
	}{{1, one, false}, {1, both, false}, {18, both, false}, {19, both, true}, {38, one, false}, {39, one, true}} {
		for _, lock := range []bool{false, true} {
			r := check(formTokens{page: "GET /buy", once: true, keeps: tt.keeps, status: 409}.spec(newTicketApp(lock), tt.actors...))
			told := slices.ContainsFunc(r.findings, func(f *finding) bool {
				return f.verdict == inconclusive && f.route == buying && f.title == "too few CSRF tokens work at the same time" && slices.Equal(f.actors, one)
			})
			if told == tt.enough || tt.enough && (len(raceFindings(r)) == 1) == lock || !tt.enough && len(r.raceHeld)+len(raceFindings(r)) > 0 {
				t.Errorf("%d tokens, %q, lock %v:\n%s", tt.keeps, tt.actors, lock, r)
			}
		}
	}
}

// The report says if few requests came to the limit.
func TestRaceFewJudged(t *testing.T) {
	a := newTicketApp(true)
	a.before = func(n int, w http.ResponseWriter, _ *http.Request) bool {
		if n > 3 && a.events > 4 {
			w.WriteHeader(http.StatusInternalServerError)
			return false
		}
		return true
	}
	if r := check(a.spec()); !r.green() || !strings.Contains(r.String(), buying+", at most 1 (in one round, only 3 of the 20 requests came so far)\n") {
		t.Errorf("got:\n%s", r)
	}
}

// An application may let in one request of a user at a time. With one user, that hides a limit that is broken.
func TestRaceOfOneUser(t *testing.T) {
	const line = "Name a\nsecond user in Race.Actors:\n  " + buying + " (anna)\n"
	for _, tt := range []struct {
		actors      []string
		found, told bool
	}{{[]string{"anna"}, false, true}, {[]string{"anna", "anna's token"}, false, true}, {[]string{"anna", "ben"}, true, false}} {
		a := newTicketApp(false)
		busy := map[string]bool{}
		a.before = func(_ int, w http.ResponseWriter, r *http.Request) bool {
			a.mu.Lock()
			defer a.mu.Unlock()
			key := who(r) + r.PathValue("id")
			if busy[key] {
				http.Error(w, "one at a time", http.StatusLocked)
				return false
			}
			busy[key] = r.PathValue("id") != "open"
			return true
		}
		s := a.spec()
		second := s.Actors[0]
		second.Name, second.User = "anna's token", "anna"
		s.Actors = append(s.Actors, second)
		s.Races[0].Actors = tt.actors
		if r := check(s); len(raceFindings(r)) == 1 != tt.found || strings.Contains(r.String(), line) != tt.told {
			t.Errorf("%q:\n%s", tt.actors, r)
		}
	}
}

// An attack with a field may give its user more rights for good, so the race comes before.
func TestRaceBeforeExtra(t *testing.T) {
	a := newTicketApp(true)
	vip := map[string]bool{}
	a.HandleFunc("GET /profile", a.in(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		defer a.mu.Unlock()
		_, _ = fmt.Fprintf(w, "vip: %v", vip[who(r)])
	}))
	a.HandleFunc("POST /profile", a.in(func(_ http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		defer a.mu.Unlock()
		vip[who(r)] = vip[who(r)] || r.PostFormValue("vip") == "true"
	}))
	a.full = func(w http.ResponseWriter, r *http.Request) { // called with the lock
		if id := r.PathValue("id"); vip[who(r)] {
			a.sold[id] = append(a.sold[id], who(r))
			return
		}
		w.WriteHeader(http.StatusConflict)
	}
	s := a.spec()
	s.Routes, s.Rules["GET /profile"], s.Rules["POST /profile"] = a.Routes(), access.SignedIn, access.SignedIn
	s.Requests["POST /profile"] = Request{Body: Form(url.Values{"name": {Marker}}), Extra: []Extra{{Field: "vip", Value: "true", Read: "GET /profile", Shows: "vip: true"}}}
	r := check(s)
	if !slices.ContainsFunc(r.findings, func(f *finding) bool { return f.id == extraField }) || len(raceFindings(r)) > 0 || len(r.raceHeld) != 1 {
		t.Errorf("want only the field:\n%s", r)
	}
}

// A visitor can send the requests too, and New can fill the body.
func TestRaceOfVisitors(t *testing.T) {
	for _, lock := range []bool{true, false} {
		a := newTicketApp(lock)
		used := map[string]int{}
		a.HandleFunc("POST /coupon", func(w http.ResponseWriter, r *http.Request) {
			code := r.PostFormValue("code")
			a.mu.Lock()
			n := used[code]
			if !a.lock {
				a.mu.Unlock()
				time.Sleep(a.gap)
				a.mu.Lock()
			}
			defer a.mu.Unlock()
			if n > 0 {
				w.WriteHeader(http.StatusGone)
				return
			}
			used[code]++
		})
		s := a.spec()
		s.Routes, s.Rules["POST /coupon"] = a.Routes(), access.Public
		n := 0
		s.Races = []Race{{Route: "POST  /coupon", Actors: []string{Anonymous}, Most: 1,
			New: func() (Params, Body, error) {
				n++
				return Params{"coupon": fmt.Sprint("c", n)}, Form(url.Values{"code": {"{coupon}"}}), nil
			},
			Count: func(p Params) (int, error) { a.mu.Lock(); defer a.mu.Unlock(); return used[p["coupon"]], nil }}}
		r := check(s)
		if lock != r.green() || !lock && (len(raceFindings(r)) != 1 || raceFindings(r)[0].route != "POST /coupon") {
			t.Errorf("lock %v:\n%s", lock, r)
		}
	}
}

func TestInvalidRaces(t *testing.T) {
	left := []LeftOut{{Routes: []string{buying}, Reason: "x"}}
	for name, tt := range map[string]struct {
		change func(*Spec, *Race)
		want   string
	}{
		"no route":      {func(_ *Spec, r *Race) { r.Route = "" }, "Route must be a method and a path"},
		"no method":     {func(_ *Spec, r *Race) { r.Route = "/events/{id}/tickets" }, "Route must be a method and a path"},
		"not in Routes": {func(_ *Spec, r *Race) { r.Route = "POST /nowhere" }, "Route is not in Routes: POST /nowhere"},
		"left out":      {func(s *Spec, _ *Race) { s.LeftOut = left; delete(s.Rules, buying); delete(s.Requests, buying) }, "LeftOut leaves its Route out: " + buying},
		"left out, all": {func(s *Spec, _ *Race) {
			s.Routes = append(s.Routes[:1:1], "/events/{id}/tickets")
			s.LeftOut = []LeftOut{{Routes: []string{"/events/{id}/tickets"}, Reason: "x"}}
		}, "LeftOut leaves its Route out"},
		"no actors":      {func(_ *Spec, r *Race) { r.Actors = nil }, "it needs Actors"},
		"unknown actor":  {func(_ *Spec, r *Race) { r.Actors = []string{"carol"} }, "Actors names an unknown actor"},
		"an actor twice": {func(_ *Spec, r *Race) { r.Actors = []string{"ben", "ben"} }, "Actors names ben twice"},
		"no limit":       {func(_ *Spec, r *Race) { r.Most = 0 }, "Most must be between 1 and 19"},
		"a large limit":  {func(_ *Spec, r *Race) { r.Most = 20 }, "Most must be between 1 and 19"},
		"no New":         {func(_ *Spec, r *Race) { r.New = nil }, "it needs New"},
		"no Count":       {func(_ *Spec, r *Race) { r.Count = nil }, "it needs Count"},
	} {
		a := newTicketApp(true)
		s := a.spec()
		s.Races = append(s.Races, s.Races[0])
		tt.change(&s, &s.Races[1])
		r := check(s)
		if text := r.String(); r.green() || !strings.Contains(text, "the spec is incomplete: bad Races number ") || !strings.Contains(text, tt.want) || len(a.asked) > 0 {
			t.Errorf("%s:\n%s", name, text)
		}
	}
}

func TestRaceOneProcessor(t *testing.T) {
	const line = "This test has only one processor (GOMAXPROCS=1)"
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(4))
	if text := check(newTicketApp(true).spec()).String(); strings.Contains(text, line) {
		t.Errorf("four processors:\n%s", text)
	}
	runtime.GOMAXPROCS(1)
	if text := check(newTicketApp(true).spec()).String(); !strings.Contains(text, line) || !strings.Contains(text, "find less:\n  "+buying+"\n") {
		t.Errorf("one processor:\n%s", text)
	}
	// With a gap, one processor is enough.
	if r := check(newTicketApp(false).spec()); len(raceFindings(r)) != 1 {
		t.Errorf("no lock:\n%s", r)
	}
}

// raceBuild is a shop with a lock and an owner check. off takes one of them out.
func raceBuild(gap time.Duration, changed func(*ticketApp)) func(*testing.T, string) Spec {
	return func(t *testing.T, off string) Spec {
		a := newTicketApp(true)
		a.trace, a.gap = &Trace{}, gap
		switch off {
		case "":
		case "lock":
			a.lock = false
			if changed != nil {
				changed(a)
			}
		case "nothing":
		case "login":
			a.before = func(int, http.ResponseWriter, *http.Request) bool { return true }
		default:
			t.Fatalf("unknown %q", off)
		}
		return a.spec()
	}
}

// heldAnyway is a second check, which holds the limit without the lock too.
func heldAnyway(a *ticketApp) {
	count := map[string]bool{}
	a.before = func(_ int, w http.ResponseWriter, r *http.Request) bool {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.trace.Ran("lock")
		if id := r.PathValue("id"); id != "open" {
			if count[id] {
				w.WriteHeader(http.StatusConflict)
				return false
			}
			count[id] = true
		}
		return true
	}
}

const notProven = "The limit in Races on these routes was not proven: take its lock out in TestProofCase"

func init() { maps.Copy(proofCases, raceCases) }

// raceCases run with those of TestProofCase.
var raceCases = map[string]proofRun{
	"race, Prove": {func(t *testing.T) { Prove(t, raceBuild(2*time.Millisecond, nil), "lock") }, true,
		[]string{"GUARDED  lock: without it, these are broken\n", "GHX-RACE-01  " + buying}, []string{"UNGUARDED", "UNPROVEN", "was not proven"}},
	"race, Prove, held anyway": {func(t *testing.T) { Prove(t, raceBuild(0, heldAnyway), "lock") }, false,
		[]string{"UNGUARDED  lock: the attacks do not succeed without it either\n", "Requests at the same moment reached the code in its place (lock), but the limit held all the same.", notProven, "may be too short:\n" + buying}, []string{"\nGUARDED"}},
	"race, ProveRoutes": {proveRace(raceBuild(2*time.Millisecond, nil), "lock"), true,
		[]string{"GUARDED  lock:", "GHX-RACE-01  " + buying}, []string{"UNGUARDED", "UNPROVEN", "was not proven"}},
	"race, ProveRoutes, held anyway": {proveRace(raceBuild(0, heldAnyway), "lock"), false,
		[]string{"UNGUARDED  lock: the attacks do not succeed", "on:  " + buying, "Requests at the same moment reached the code in its place (lock)", notProven}, []string{"\nGUARDED", "UNPROVEN"}},
	"race, ProveRoutes, unnamed code": {proveRace(raceBuild(2*time.Millisecond, nil)), false,
		[]string{"UNPROVEN  lock: an attack succeeds without it, and reached code that the Proof does not name", `Runs: []string{"lock"}`}, []string{"\nGUARDED"}},
	// Another defence of the same application is proven, and the lock is not.
	"race, no proof for the lock": {func(t *testing.T) {
		ProveRoutes(t, func(t *testing.T, off string) Spec {
			s := raceBuild(0, nil)(t, map[string]string{"": "", "login": "login"}[off])
			if off == "login" {
				do := s.Target.do
				s.Target.do = func(r *http.Request) exchange {
					if who(r) == "" && r.URL.Path != "/me" {
						r.Header.Set("X-User", "somebody")
					}
					return do(r)
				}
			}
			return s
		}, Proof{Defence: "login", Routes: []string{buying}}, Proof{Unproven: "x", Routes: []string{"GET /me"}})
	}, true, []string{"\nGUARDED  login:", notProven, buying + "\n"}, []string{"UNPROVEN"}},
}

func proveRace(build func(*testing.T, string) Spec, runs ...string) func(*testing.T) {
	return func(t *testing.T) {
		ProveRoutes(t, build, Proof{Defence: "lock", Routes: []string{buying}, Runs: runs}, Proof{Unproven: "x", Routes: []string{"GET /me"}})
	}
}

// Under ProveRoutes, only the limits on the routes of a Proof are tried.
func TestRaceOnlyWanted(t *testing.T) {
	a := newTicketApp(true)
	if r := checkOnly(a.spec(), map[string]bool{"GET /me": true}, false); a.events > 0 || len(r.raced) > 0 {
		t.Errorf("%d limits:\n%s", a.events, r)
	}
	if r := checkOnly(a.spec(), map[string]bool{buying: true}, false); len(r.raceHeld) != 1 || r.heldOn[buying] == 0 {
		t.Errorf("the route of the Proof:\n%s", r)
	}
}
