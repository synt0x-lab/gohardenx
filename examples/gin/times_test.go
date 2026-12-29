package app

import (
	"net/http"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/synt0x-lab/gohardenx/examples/internal/sampletest"
)

// The time limits of guard.Server, and other times for single routes, on a real server.
func TestTimes(t *testing.T) {
	router := func(h gin.HandlerFunc) http.Handler {
		e := gin.New()
		e.GET("/slow/:kind", h)
		return e
	}
	inside := func(h http.Handler) http.Handler { return router(gin.WrapH(h)) }
	a := New()
	sampletest.Times(t, a.Engine, spec(t, a), router(func(c *gin.Context) { sampletest.Slow(c.Writer, c.Request) }), inside)
}
