//go:build starter

package start

import (
	"testing"

	"github.com/synt0x-lab/gohardenx/attack"
)

func TestStarter(t *testing.T) { attack.WriteStarter(t, "security_test.go", newApp().mux.Routes()) }
