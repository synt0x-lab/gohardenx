// A program that is not a test must not be able to attack anything.
package main

import (
	"testing"

	"github.com/synt0x-lab/gohardenx/attack"
)

type fake struct{ testing.TB }

func (fake) Helper() {}

func main() { attack.Run(fake{}, attack.Spec{}) }
