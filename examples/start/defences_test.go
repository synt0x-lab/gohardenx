package start

import (
	"net/http"
	"testing"

	"github.com/synt0x-lab/gohardenx/attack"
)

func TestDefences(t *testing.T) {
	attack.Prove(t, without, "headers", "cache", "host", "csrf", "body", "sign-in", "roles", "owner")
}

// without builds the application, and takes the defence out that off names.
func without(t *testing.T, off string) attack.Spec {
	a, trace := newApp(), &attack.Trace{}
	h := guarded(t, a)
	if off != "" {
		h = attack.Without(t, h, trace, off)
	}
	s := spec(a, h)
	s.Trace = trace
	return s
}

// The time limits are those of the server and not of the handler. So this test takes another server.
func TestTimeLimits(t *testing.T) {
	attack.Prove(t, func(t *testing.T, off string) attack.Spec {
		a := newApp()
		h := guarded(t, a)
		s := spec(a, h)
		if off == "time" {
			s.Target = attack.Server(&http.Server{Handler: h})
		}
		return s
	}, "time")
}
