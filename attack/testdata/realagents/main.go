// A program that is not a test must not write rules for agents.
package main

import (
	"testing"

	"github.com/synt0x-lab/gohardenx/attack"
)

func main() { attack.WriteAgentRules(&testing.T{}, "AGENTS.md") }
