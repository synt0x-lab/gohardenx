package app

import (
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/adaptor"

	"github.com/synt0x-lab/gohardenx/examples/internal/sampletest"
)

// The time limits of guard.Server, and other times for single routes, on a real server.
//
// Fiber has a server of its own, app.Listen, with its own fields for the time. attack.Server and guard.Server
// are for http.Server, so they need the adaptor. That gives guard no writer of Fiber.
func TestTimes(t *testing.T) {
	slow := fiber.New()
	slow.Get("/slow/:kind", adaptor.HTTPHandlerFunc(sampletest.Slow))
	a := New()
	sampletest.Times(t, adaptor.FiberApp(a.Fiber), spec(t, a), adaptor.FiberApp(slow), nil)
}
