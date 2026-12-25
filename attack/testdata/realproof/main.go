// A program that is not a test must not be able to take out a defence.
package main

import (
	"testing"

	"github.com/synt0x-lab/gohardenx/attack"
)

func main() {
	attack.ProveRoutes(&testing.T{}, func(*testing.T, string) attack.Spec { return attack.Spec{} },
		attack.Proof{Defence: "owner-check", Routes: []string{"GET /notes/{id}"}})
}
