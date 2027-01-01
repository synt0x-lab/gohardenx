package start

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/attack"
	"github.com/synt0x-lab/gohardenx/route"
)

// office sells tickets. It keeps everything in memory, where your application has a database.
type office struct {
	route.Mux
	hides func(*http.Request) string // what the log has instead of the cookie
	lock  sync.Locker                // held from the look at the seats to the sale

	mu       sync.Mutex // for the maps
	sessions map[string]string
	seats    map[string]int
	tickets  map[string][]string
	log      lines
}

// lines is a log in memory. The test reads it while the application writes.
type lines struct {
	mu   sync.Mutex
	text bytes.Buffer
}

func (l *lines) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.Write(b)
}

func (l *lines) read() ([]byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return bytes.Clone(l.text.Bytes()), nil
}

// noLock takes the place of the lock. It gives the other requests time to come in between.
type noLock struct{}

func (noLock) Lock()   {}
func (noLock) Unlock() {}

// newOffice returns the application, or the one without a defence.
func newOffice(t *testing.T, off string) *office {
	a := &office{lock: &sync.Mutex{}, sessions: map[string]string{}, seats: map[string]int{"open": 1e9}, tickets: map[string][]string{},
		hides: func(*http.Request) string { return "hidden" }}
	switch off {
	case "":
	case "lock":
		a.lock = noLock{}
	case "log-filter":
		a.hides = func(r *http.Request) string { return r.Header.Get("Cookie") }
	default:
		t.Fatalf("unknown defence %q", off)
	}
	a.HandleFunc("GET /me", a.signedIn(func(w http.ResponseWriter, _ *http.Request, user string) { _, _ = fmt.Fprintf(w, "You are %s.", user) }))
	a.HandleFunc("POST /events/{id}/tickets", a.signedIn(a.buy))
	return a
}

func (a *office) signedIn(next func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(&a.log, "%s %s cookie=%s\n", r.Method, r.URL.Path, a.hides(r))
		user := ""
		if c, err := r.Cookie("session"); err == nil {
			a.mu.Lock()
			user = a.sessions[c.Value]
			a.mu.Unlock()
		}
		if user == "" {
			http.Error(w, "please sign in", http.StatusUnauthorized)
			return
		}
		next(w, r, user)
	}
}

func (a *office) buy(w http.ResponseWriter, r *http.Request, user string) {
	id := r.PathValue("id")
	a.lock.Lock()
	defer a.lock.Unlock()
	if a.sold(id) >= a.seatsOf(id) {
		http.Error(w, "sold out", http.StatusConflict)
		return
	}
	time.Sleep(time.Millisecond) // as long as a question to a database
	a.mu.Lock()
	defer a.mu.Unlock()
	a.tickets[id] = append(a.tickets[id], user)
	_, _ = fmt.Fprint(w, "your ticket")
}

func (a *office) sold(event string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.tickets[event])
}

func (a *office) seatsOf(event string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.seats[event]
}

func (a *office) newEvent(seats int) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	id := fmt.Sprint(len(a.seats))
	a.seats[id] = seats
	return id
}

func (a *office) actor(name string) attack.Actor {
	return attack.Actor{Name: name, Sees: "You are " + name + ".", Login: func() (attack.Auth, error) {
		id := rand.Text()
		a.mu.Lock()
		defer a.mu.Unlock()
		a.sessions[id] = name
		return func(r *http.Request) error { r.AddCookie(&http.Cookie{Name: "session", Value: id}); return nil }, nil
	}}
}

func officeSpec(t *testing.T, off string) attack.Spec {
	a := newOffice(t, off)
	return attack.Spec{
		Target: attack.Handler(http.NewCrossOriginProtection().Handler(a)), Routes: a.Routes(), LoginCheck: "GET /me",
		Actors:   []attack.Actor{a.actor("anna"), a.actor("ben")},
		Rules:    access.Rules{"GET /me": access.SignedIn, "POST /events/{id}/tickets": access.SignedIn},
		Requests: map[string]attack.Request{"POST /events/{id}/tickets": {Params: attack.Params{"id": "open"}, Shows: "your ticket"}},
		Races: []attack.Race{{
			Route: "POST /events/{id}/tickets", Actors: []string{"anna", "ben"}, Most: 1,
			New: func() (attack.Params, attack.Body, error) { // an event with one seat
				return attack.Params{"id": a.newEvent(1)}, attack.Body{}, nil
			},
			Count: func(p attack.Params) (int, error) { return a.sold(p["id"]), nil },
		}},
		Log: a.log.read,
		NotChecked: []attack.NotChecked{
			{Check: attack.Headers, Reason: "not what this sample is about"},
			{Check: attack.NoStore, Reason: "not what this sample is about"},
			{Check: attack.Cookies, Reason: "this sample has no login form"},
		},
	}
}

// Without the lock, one seat is sold several times. Without the filter, each session is in the log.
func TestLimitsAndLog(t *testing.T) {
	attack.Prove(t, officeSpec, "lock", "log-filter")
}
