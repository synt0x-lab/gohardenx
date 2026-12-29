package app

import (
	"net/http"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"github.com/synt0x-lab/gohardenx/examples/internal/sampletest"
)

// The time limits of guard.Server, and other times for single routes, on a real server.
func TestTimes(t *testing.T) {
	router := func(h http.HandlerFunc) http.Handler {
		r := chi.NewRouter()
		r.Use(middleware.Compress(5), middleware.RequestLogger(quiet{})) // these have writers of their own
		r.Get("/slow/{kind}", h)
		return r
	}
	inside := func(h http.Handler) http.Handler { return router(h.ServeHTTP) }
	a := New()
	sampletest.Times(t, guarded(t, a), spec(t, a), router(sampletest.Slow), inside)
}

// quiet is a log that nobody reads.
type quiet struct{}

func (quiet) NewLogEntry(*http.Request) middleware.LogEntry           { return quiet{} }
func (quiet) Write(int, int, http.Header, time.Duration, interface{}) {}
func (quiet) Panic(interface{}, []byte)                               {}
