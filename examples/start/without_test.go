package start

import (
	"database/sql/driver"
	"net/http"
	"strings"
	"testing"

	"github.com/synt0x-lab/gohardenx/attack"
	"github.com/synt0x-lab/gohardenx/examples/internal/sampletest"
)

const findNote = "SELECT true FROM notes WHERE text = ? AND owner = ?"

// The application itself has no place to take these defences out, so it is done from the outside.
func TestDefencesFromOutside(t *testing.T) {
	attack.ProveRoutes(t, func(t *testing.T, off string) attack.Spec {
		a := newApp()
		s := spec(a)
		trace := &attack.Trace{}
		s.Trace = trace
		db := sampletest.OpenDB(t, func(query string, args []driver.NamedValue) bool {
			for _, n := range a.notes {
				if n.text == args[0].Value && (n.owner == args[1].Value || !strings.Contains(query, "owner = ?")) {
					return true
				}
			}
			return false
		})
		switch off {
		case "":
		case "no-store":
			s.Target = attack.Handler(attack.DropHeaders(t, a, "Cache-Control"))
		case "cross-origin":
			s.Target = attack.Handler(attack.ChangeRequests(t, a, func(r *http.Request) {
				r.Header.Del("Sec-Fetch-Site")
				r.Header.Del("Origin")
			}))
		case "note-owner":
			db = attack.ReplaceQueries(t, db, trace, attack.Query{
				Name: "findNote", Old: findNote, New: strings.Replace(findNote, "owner = ?", "? IS NOT NULL", 1),
			})
		default:
			t.Fatalf("unknown defence %q", off)
		}
		a.ownsNote = func(u user, n note) bool {
			var found bool
			return db.QueryRow(findNote, n.text, u.name).Scan(&found) == nil
		}
		return s
	},
		attack.Proof{Defence: "no-store", Routes: []string{"GET /account"}},
		attack.Proof{Defence: "cross-origin", Routes: []string{"POST /notes/{id}"}},
		attack.Proof{Defence: "note-owner", Routes: []string{"GET /notes/{id}", "POST /notes/{id}"}, Runs: []string{"findNote"}},
		attack.Proof{Unproven: "TestDefences shows it", Routes: []string{"GET /admin/users"}},
	)
}
