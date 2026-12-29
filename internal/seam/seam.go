// Package seam joins guard with attack and route, without an exported name in any of them: the attacks
// ask which guard a request met, a test takes out one of its defences, and guard takes the routes of a
// mux over. Other modules cannot import it.
package seam

import (
	"context"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/synt0x-lab/gohardenx/access"
)

// Without returns a copy of a handler from guard that has one defence less. Where the defence would
// have looked at a request, the copy calls ran. Package guard sets it. It is nil if the program does
// not have that package.
var Without func(h http.Handler, defence string, ran func()) (http.Handler, error)

// Take returns the routes of a *route.Mux and closes it: nobody can register a route or serve it any
// more. It reports false if the mux was taken before. Package route sets it.
var Take func(mux any) (routes []Route, ok bool)

// Route is a pattern with its handler.
type Route struct {
	Pattern string
	Handler http.Handler
}

// Off is a defence that the application has switched off. It has the fields of guard.Off.
type Off struct{ Defence, Route, Reason string }

// Time is a route with its time limit.
type Time struct {
	Route string
	Limit time.Duration
}

// Guard is what a handler of package guard says about itself. It does not change.
type Guard struct {
	Rules map[string]access.Rule // by route and method; nil if it checks none
	Offs  []Off
	// Origins are other sites whose requests it lets in.
	Origins []string
	// Times are the limits of routes that have others than the server.
	Times []Time
}

// Meeting is one guard on the way of a request, and the address that it saw there: a handler in front
// may have changed it.
type Meeting struct {
	Guard *Guard
	Path  string // escaped
}

// Met is what the guards on the way of one request have said. The application may handle a request in
// several goroutines, so it is safe for concurrent use.
type Met struct {
	mu                         sync.Mutex
	all                        []Meeting
	hostRefused, hostUnchecked bool
}

type key struct{}

// Listen returns a context in which guards can say that they are there.
func Listen(ctx context.Context) (context.Context, *Met) {
	m := &Met{}
	return context.WithValue(ctx, key{}, m), m
}

// Meet says that a request met a guard. Outside the attacks, nobody listens.
func Meet(r *http.Request, g *Guard) {
	say(r, func(m *Met) { m.all = append(m.all, Meeting{g, r.URL.EscapedPath()}) })
}

// HostRefused says that a guard does not answer for the host of the request. It reports whether
// somebody listens.
func HostRefused(r *http.Request) bool { return say(r, func(m *Met) { m.hostRefused = true }) }

// HostUnchecked says that a guard would have looked at the host, but the check is off on this route.
func HostUnchecked(r *http.Request) { say(r, func(m *Met) { m.hostUnchecked = true }) }

func say(r *http.Request, what func(*Met)) bool {
	m, _ := r.Context().Value(key{}).(*Met)
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	what(m)
	return true
}

// Host returns what the guards said about the host of the request.
func (m *Met) Host() (refused, unchecked bool) {
	if m == nil {
		return false, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.hostRefused, m.hostUnchecked
}

// Guards returns all that the request met, the outer one first.
func (m *Met) Guards() []Meeting {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.all)
}
