package app

import (
	"context"
	"net/http"
	"testing"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humachi"
	"github.com/go-chi/chi/v5"

	"github.com/synt0x-lab/gohardenx/examples/internal/sampletest"
)

// The time limits of guard.Server, and other times for single routes, on a real server.
func TestTimes(t *testing.T) {
	router := func(h http.HandlerFunc) http.Handler {
		r := chi.NewMux()
		api := humachi.New(r, huma.DefaultConfig("slow", "1"))
		huma.Get(api, "/slow/{kind}", func(context.Context, *struct {
			Kind string `path:"kind"`
		}) (*huma.StreamResponse, error) {
			return &huma.StreamResponse{Body: func(ctx huma.Context) {
				req, w := humachi.Unwrap(ctx)
				h(w, req)
			}}, nil
		})
		return r
	}
	inside := func(h http.Handler) http.Handler { return router(h.ServeHTTP) }
	a := New()
	sampletest.Times(t, a.Router, spec(t, a), router(sampletest.Slow), inside)
}
