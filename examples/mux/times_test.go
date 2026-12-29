package app

import (
	"net/http"
	"testing"

	"github.com/gorilla/mux"

	"github.com/synt0x-lab/gohardenx/examples/internal/sampletest"
)

// The time limits of guard.Server, and other times for single routes, on a real server.
func TestTimes(t *testing.T) {
	router := func(h http.HandlerFunc) http.Handler {
		r := mux.NewRouter()
		r.HandleFunc("/slow/{kind}", h).Methods("GET")
		return r
	}
	inside := func(h http.Handler) http.Handler { return router(h.ServeHTTP) }
	a := New()
	sampletest.Times(t, a.Router, spec(t, a), router(sampletest.Slow), inside)
}
