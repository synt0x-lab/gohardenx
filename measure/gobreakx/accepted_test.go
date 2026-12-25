package gobreakx

import (
	"errors"
	"testing"

	"github.com/synt0x-lab/gohardenx/attack"
)

// nothingAccepted makes sure that the measurement counts every finding. What a baseline or
// an exception accepts would be missing in the result, and nobody would see it.
func nothingAccepted(s attack.Spec) error {
	if s.Baseline != "" || len(s.Exceptions) > 0 {
		return errors.New("the Spec of the measurement must not have a Baseline or Exceptions")
	}
	return nil
}

func TestNothingAccepted(t *testing.T) {
	if err := nothingAccepted(attack.Spec{}); err != nil {
		t.Error(err)
	}
	if nothingAccepted(attack.Spec{Baseline: "testdata/baseline.json"}) == nil || nothingAccepted(attack.Spec{Exceptions: []attack.Exception{{}}}) == nil {
		t.Error("accepted findings are not noticed")
	}
}
