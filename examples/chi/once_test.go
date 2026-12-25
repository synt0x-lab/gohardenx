//go:build starter

package app

import (
	"testing"

	"github.com/synt0x-lab/gohardenx/adapters/chiroute"
	"github.com/synt0x-lab/gohardenx/attack"
)

func TestStarter(t *testing.T) {
	routes, err := chiroute.Routes(New().Router)
	if err != nil {
		t.Fatal(err)
	}
	attack.WriteStarter(t, "security_test.go", routes)
}
