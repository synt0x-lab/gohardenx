package start

import (
	"testing"

	"github.com/synt0x-lab/gohardenx/attack"
)

func TestDefences(t *testing.T) {
	attack.Prove(t, func(t *testing.T, off string) attack.Spec {
		a := newApp()
		switch off {
		case "":
		case "owner-check":
			a.ownsNote = func(user, note) bool { return true }
		case "admin-only":
			a.isAdmin = func(user) bool { return true }
		default:
			t.Fatalf("unknown defence %q", off)
		}
		return spec(a)
	}, "owner-check", "admin-only")
}
