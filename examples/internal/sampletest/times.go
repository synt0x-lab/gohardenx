package sampletest

import (
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/synt0x-lab/gohardenx/attack"
	"github.com/synt0x-lab/gohardenx/guard"
)

// Slow is a route of a framework that needs longer than the server of Times allows. A sample gives it the
// framework's own ResponseWriter.
func Slow(w http.ResponseWriter, _ *http.Request) {
	_, _ = io.WriteString(w, "begin ")
	time.Sleep(2 * time.Second)
	_, _ = io.WriteString(w, "end")
}

// Times proves that guard.Server and Basics.TimeOn work with a framework.
//
// s has the attacks on app, what the sample gives its server. slow is a router with Slow at GET /slow/{kind}. around, if
// it is not nil, is a router that gives every request to a handler, so guard gets the framework's own
// ResponseWriter.
func Times(t *testing.T, app http.Handler, s attack.Spec, slow http.Handler, around func(http.Handler) http.Handler) {
	t.Helper()
	protect := func(h http.Handler) http.Handler {
		g, err := guard.WithoutRules(h, guard.Basics{
			TimeOn: map[string]time.Duration{"GET /slow/timed": time.Minute},
			Off:    []guard.Off{{Defence: "time", Route: "GET /slow/free", Reason: "a test"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	t.Run("slow clients", func(t *testing.T) {
		t.Parallel()
		s.Target = attack.Server(guard.Server("", app))
		attack.Run(t, s)
	})
	places := map[string]http.Handler{"guard outside": protect(slow)}
	if around != nil {
		places["guard inside"] = around(protect(http.HandlerFunc(Slow)))
	}
	for place, h := range places {
		t.Run(place, func(t *testing.T) {
			t.Parallel()
			server := guard.Server("", h)
			server.WriteTimeout = time.Second
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			go func() { _ = server.Serve(l) }()
			defer func() { _ = server.Close() }()
			var all sync.WaitGroup
			for kind, want := range map[string]bool{"timed": true, "free": true, "plain": false} {
				all.Go(func() {
					var body []byte
					res, err := (&http.Client{Transport: &http.Transport{}}).Get("http://" + l.Addr().String() + "/slow/" + kind)
					if err == nil {
						body, err = io.ReadAll(res.Body)
						_ = res.Body.Close()
					}
					if got := err == nil && strings.HasSuffix(string(body), "end"); got != want {
						t.Errorf("/slow/%s: the whole answer came: %t (%q, %v)", kind, got, body, err)
					}
				})
			}
			all.Wait()
		})
	}
}
