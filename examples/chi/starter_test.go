package app

import (
	"testing"

	"github.com/synt0x-lab/gohardenx/examples/internal/sampletest"
)

func TestStarterFile(t *testing.T) {
	f := sampletest.Copy(t)
	if src := f.Start(); src != sampletest.Stored(t, "testdata/security_test.go.txt") {
		t.Errorf("testdata/security_test.go.txt is not this file:\n%s", src)
	}
	f.Fails("nothing filled in", "TODO 1: build your application here")
}
