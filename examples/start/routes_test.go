package start

import (
	"testing"

	"github.com/synt0x-lab/gohardenx/attack"
)

func TestEachRoute(t *testing.T) {
	attack.ProveRoutes(t, without,
		attack.Proof{Defence: "owner-check", Routes: []string{"GET /notes/{id}", "POST /notes/{id}"}},
		attack.Proof{Defence: "admin-only", Routes: []string{"GET /admin/users"}},
		attack.Proof{Unproven: "only shows who is signed in", Routes: []string{"GET /account"}},
	)
}

// without builds the application without the defence that off names.
func without(t *testing.T, off string) attack.Spec {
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
}
