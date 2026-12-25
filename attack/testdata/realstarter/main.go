// A program that is not a test must not write a test.
package main

import (
	"testing"

	"github.com/synt0x-lab/gohardenx/attack"
)

func main() { attack.WriteStarter(&testing.T{}, "x_test.go", []string{"GET /"}) }
