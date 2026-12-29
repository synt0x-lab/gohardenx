package start

import (
	"testing"

	"github.com/synt0x-lab/gohardenx/attack"
)

func TestDefences(t *testing.T) {
	attack.Prove(t, without, "headers", "cache", "csrf", "body", "sign-in", "roles", "owner")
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
