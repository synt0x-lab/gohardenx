// Package route records the routes of an application, so that a test can see
// all of them. It is a thin layer over http.ServeMux and is safe to use in
// production code: it does not import the testing package.
package route

import (
	"net/http"
	"slices"
	"sync"
)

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
}

// Handle registers a handler. Like http.ServeMux, it panics if the pattern is
// invalid or conflicts with another one.
func (m *Mux) Handle(pattern string, h http.Handler) {
	m.mux.Handle(pattern, h)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.patterns = append(m.patterns, pattern)
}

// HandleFunc registers a handler function.
func (m *Mux) HandleFunc(pattern string, h func(http.ResponseWriter, *http.Request)) {
	if h == nil {
		panic("route: nil handler")
	}
	m.Handle(pattern, http.HandlerFunc(h))
}

// ServeHTTP dispatches the request like http.ServeMux.
func (m *Mux) ServeHTTP(w http.ResponseWriter, r *http.Request) { m.mux.ServeHTTP(w, r) }

// Routes returns the registered patterns in the order of registration.
func (m *Mux) Routes() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.patterns)
}
