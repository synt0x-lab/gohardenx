package app

import (
	"net/http"
	"testing"

	"github.com/emicklei/go-restful/v3"

	"github.com/synt0x-lab/gohardenx/examples/internal/sampletest"
)

// The time limits of guard.Server, and other times for single routes, on a real server.
//
// The guard is around the container, as in the documentation. Behind it, it gets a restful.Response, which
// has no Unwrap and so hides the connection: there, TimeOn has no effect.
func TestTimes(t *testing.T) {
	router := func(h http.HandlerFunc) http.Handler {
		c, s := restful.NewContainer(), new(restful.WebService)
		s.Route(s.GET("/slow/{kind}").To(func(r *restful.Request, w *restful.Response) { h(w, r.Request) }))
		return c.Add(s)
	}
	a := New()
	sampletest.Times(t, a.Handler, spec(t, a), router(sampletest.Slow), nil)
}
