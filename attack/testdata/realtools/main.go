// A program that is not a test must not be able to take a defence out.
package main

import (
	"database/sql"
	"net/http"
	"os"
	"testing"

	"github.com/synt0x-lab/gohardenx/attack"
)

type fake struct{ testing.TB }

func (fake) Helper()        {}
func (fake) Cleanup(func()) {}

func main() {
	switch os.Args[1] {
	case "DropHeaders":
		attack.DropHeaders(fake{}, http.NotFoundHandler(), "X")
	case "Without":
		attack.Without(fake{}, http.NotFoundHandler(), nil, "csrf")
	case "ChangeRequests":
		attack.ChangeRequests(fake{}, http.NotFoundHandler(), func(*http.Request) {})
	case "ReplaceQueries":
		attack.ReplaceQueries(fake{}, &sql.DB{}, nil, attack.Query{Name: "a", Old: "b", New: "c"})
	}
}
