package app

import (
	"net/http"
	"testing"

	"github.com/labstack/echo/v5"

	"github.com/synt0x-lab/gohardenx/examples/internal/sampletest"
)

// The time limits of guard.Server, and other times for single routes, on a real server.
func TestTimes(t *testing.T) {
	router := func(h echo.HandlerFunc) http.Handler {
		e := echo.New()
		e.GET("/slow/:kind", h)
		return e
	}
	inside := func(h http.Handler) http.Handler { return router(echo.WrapHandler(h)) }
	a := New()
	sampletest.Times(t, a.Echo, spec(t, a), router(func(c *echo.Context) error { sampletest.Slow(c.Response(), c.Request()); return nil }), inside)
}
