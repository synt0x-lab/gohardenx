// Package route records the routes of an application, so that a test can see
// all of them. It is a thin layer over http.ServeMux and is safe to use in
// production code: it does not import the testing package.
package route

import (
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/synt0x-lab/gohardenx/internal/seam"
)

// Fallback is the pattern for what no other route serves, for routers that keep that handler
// apart from their routes, such as NotFound of chi. Add it to the list of routes by hand.
// Mux never returns it: there, the pattern "/" does the same.
//
// It serves every method. So a rule names one, as for each pattern without a method:
//
//	"GET " + route.Fallback: access.Nobody,
const Fallback = "/ (fallback)"

// Mux is an http.ServeMux that remembers its patterns. The zero value is ready
// to use. Matching is entirely that of http.ServeMux.
//
// Patterns are recorded exactly as registered. One without a method
// ("/export") serves every method, and one that ends in a slash ("/files/")
// serves everything below it; neither is rewritten or expanded. Routes inside a
// handler mounted under such a prefix are not visible to Mux.
type Mux struct {
	mux      http.ServeMux
	mu       sync.Mutex
	patterns []string
	handlers []http.Handler // of the patterns
	taken    atomic.Bool    // by guard.WithRules
	told     sync.Once
}

// Handle registers a handler. Like http.ServeMux, it panics if the pattern is
// invalid or conflicts with another one. It also panics if the Mux was given to guard.WithRules: a
// route that is registered later would have no rule.
func (m *Mux) Handle(pattern string, h http.Handler) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.taken.Load() {
		panic("route: the Mux was given to guard.WithRules, so no route can be added: " + pattern)
	}
	m.mux.Handle(pattern, h)
	m.patterns = append(m.patterns, pattern)
	m.handlers = append(m.handlers, h)
}

// HandleFunc registers a handler function.
func (m *Mux) HandleFunc(pattern string, h func(http.ResponseWriter, *http.Request)) {
	if h == nil {
		panic("route: nil handler")
	}
	m.Handle(pattern, http.HandlerFunc(h))
}

// ServeHTTP dispatches the request like http.ServeMux. If the Mux was given to guard.WithRules, it
// answers every request with 500: nothing would check the rules here. Serve the handler that WithRules
// returned.
func (m *Mux) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if m.taken.Load() {
		m.told.Do(func() {
			slog.Error("route: this Mux was given to guard.WithRules and answers nothing itself; serve the handler that WithRules returned")
		})
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	m.mux.ServeHTTP(w, r)
}

func init() {
	seam.Take = func(mux any) ([]seam.Route, bool) {
		m := mux.(*Mux)
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.taken.Swap(true) {
			return nil, false
		}
		out := make([]seam.Route, len(m.patterns))
		for i, p := range m.patterns {
			out[i] = seam.Route{Pattern: p, Handler: m.handlers[i]}
		}
		return out, true
	}
}

// Routes returns the registered patterns in the order of registration.
func (m *Mux) Routes() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.patterns)
}
