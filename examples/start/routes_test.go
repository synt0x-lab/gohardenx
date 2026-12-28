package start

import (
	"testing"

	"github.com/synt0x-lab/gohardenx/attack"
)

func TestEachRoute(t *testing.T) {
	attack.ProveRoutes(t, without,
		attack.Proof{Defence: "owner", Routes: []string{"GET /notes/{id}", "POST /notes/{id}"}, Runs: []string{"owner"}},
		attack.Proof{Defence: "roles", Routes: []string{"GET /admin/users"}, Runs: []string{"roles"}},
		attack.Proof{Defence: "sign-in", Routes: []string{"GET /account"}, Runs: []string{"sign-in"}},
	)
}
