package start

import (
	"context"
	"database/sql/driver"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/synt0x-lab/gohardenx/attack"
	"github.com/synt0x-lab/gohardenx/examples/internal/sampletest"
	"github.com/synt0x-lab/gohardenx/guard"
)

const findNote = "SELECT true FROM notes WHERE id = ? AND owner = ?"

// The other way to take a defence out, for an application without guard or for what guard does not do:
// from the outside. Here the owner of a note is in a database.
func TestDefencesFromOutside(t *testing.T) {
	attack.ProveRoutes(t, func(t *testing.T, off string) attack.Spec {
		a := newApp()
		trace := &attack.Trace{}
		db := sampletest.OpenDB(t, func(query string, args []driver.NamedValue) bool {
			a.mu.Lock()
			defer a.mu.Unlock()
			for id, n := range a.notes {
				if strconv.Itoa(id) == args[0].Value && (n.owner == args[1].Value || !strings.Contains(query, "owner = ?")) {
					return true
				}
			}
			return false
		})
		c := a.config()
		c.Owns["note"] = func(ctx context.Context, u guard.User, id map[string]string) (bool, error) {
			var found bool
			return db.QueryRowContext(ctx, findNote, id["id"], u.ID).Scan(&found) == nil, nil
		}
		h, err := guard.WithRules(&a.mux, c)
		if err != nil {
			t.Fatal(err)
		}
		s := spec(a, h)
		s.Trace = trace
		switch off {
		case "":
		case "no-store":
			s.Target = attack.Handler(attack.DropHeaders(t, h, "Cache-Control"))
		case "cross-origin":
			s.Target = attack.Handler(attack.ChangeRequests(t, h, func(r *http.Request) {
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
		return s
	},
		attack.Proof{Defence: "no-store", Routes: []string{"GET /account"}},
		attack.Proof{Defence: "cross-origin", Routes: []string{"POST /notes/{id}"}},
		attack.Proof{Defence: "note-owner", Routes: []string{"GET /notes/{id}", "POST /notes/{id}"}, Runs: []string{"findNote"}},
		attack.Proof{Unproven: "TestDefences shows it", Routes: []string{"GET /admin/users"}},
	)
}
