package handmade

import (
	"crypto/rand"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/attack"
)

// third builds an app with a page to read a note and an action on it.
// act runs before the owner check if early, else after it.
func third(t *testing.T, early bool, act func(n *note, u *user), page func(n *note) string, refuse http.HandlerFunc) {
	a := newTestApp(defaultGuards())
	a.mux.HandleFunc("POST /notes/{id}/act", a.signedIn(func(w http.ResponseWriter, r *http.Request, u *user) {
		n := a.findNote(r)
		if n != nil && early {
			act(n, u)
		}
		if n == nil || n.owner != u.id {
			refuse(w, r)
			return
		}
		if !early {
			act(n, u)
		}
		_, _ = fmt.Fprint(w, "action done")
	}))
	a.mux.HandleFunc("GET /api/notes/{id}", a.signedIn(func(w http.ResponseWriter, r *http.Request, u *user) {
		n := a.findNote(r)
		if n == nil || n.owner != u.id {
			http.NotFound(w, r)
			return
		}
		_, _ = fmt.Fprint(w, n.text+"\n"+page(n))
	}))
	s := a.spec()
	s.Rules["GET /api/notes/{id}"] = access.Owner("note")
	s.Rules["POST /notes/{id}/act"] = access.Owner("note")
	s.Requests["POST /notes/{id}/act"] = attack.Request{Shows: "action done"}
	o := s.Objects["note"]
	o.Read = "GET /api/notes/{id}"
	s.Objects["note"] = o
	attack.Run(t, s)
}

// Holes: must not be green.

// The change is per account and happens only once, like a new follower.
func TestFixtureThirdHole1OnlyOnce(t *testing.T) {
	faulty(t)
	f := map[[2]int]bool{}
	third(t, true, func(n *note, u *user) { f[[2]int{n.owner, u.id}] = true },
		func(n *note) string {
			s := "shared with:"
			for k := 1; k < 9; k++ {
				if f[[2]int{n.owner, k}] {
					s += fmt.Sprintf(" user%d", k)
				}
			}
			return s
		}, http.NotFound)
}

// ticking returns a clock that moves on with every look. Time.Now does not on Windows, where two
// looks one after the other often get the same time.
func ticking() func() time.Time {
	var last time.Time
	return func() time.Time {
		now := time.Now().Round(0) // the time that is shown; After would look at another clock
		if !now.After(last) {
			now = last.Add(time.Microsecond)
		}
		last = now
		return now
	}
}

// The page also has a random token, a clock and a counter.
func TestFixtureThirdHole2NoisyPage(t *testing.T) {
	faulty(t)
	pub, c, now := map[int]bool{}, 0, ticking()
	third(t, true, func(n *note, _ *user) { pub[n.id] = true },
		func(n *note) string {
			c++
			return fmt.Sprintf("public=%v csrf=%s at %s view %d", pub[n.id], rand.Text(), now().Format(time.RFC3339Nano), c)
		}, http.NotFound)
}

// A number of the note goes up, next to a counter that goes up by itself.
func TestFixtureThirdHole3Votes(t *testing.T) {
	faulty(t)
	v := map[int]int{}
	third(t, true, func(n *note, _ *user) { v[n.id]++ },
		func(n *note) string { return fmt.Sprintf("votes: %d", v[n.id]) }, http.NotFound)
}

// The object is changed only a moment later, by a worker. This is a known limit:
// the hole is there, and the run is green. See the documentation.
func TestKnownLimitChangedLater(t *testing.T) {
	pub, foreign := map[int]bool{}, []int{}
	third(t, true, func(n *note, u *user) {
		if n.owner != u.id {
			foreign = append(foreign, n.id)
		}
	}, func(n *note) string { return fmt.Sprintf("public=%v", pub[n.id]) }, http.NotFound)
	for _, id := range foreign { // the worker, which is so late here that the clock does not matter
		pub[id] = true
	}
	if len(pub) == 0 {
		t.Error("the hole is not there, so this shows no limit")
	}
}

// Correct applications: should be green.

func TestThirdGood1NoisyPage(t *testing.T) {
	pub, c, now := map[int]bool{}, 0, ticking()
	third(t, false, func(n *note, _ *user) { pub[n.id] = true },
		func(n *note) string {
			c++
			return fmt.Sprintf("public=%v csrf=%s at %s view %d", pub[n.id], rand.Text(), now().Format(time.RFC3339Nano), c)
		}, http.NotFound)
}
func TestThirdGood2GrowingFeed(t *testing.T) {
	c := 0
	third(t, false, func(*note, *user) {},
		func(*note) string {
			c++
			s := ""
			for i := range c / 5 {
				s += fmt.Sprintf("news %d\n", i)
			}
			return s
		}, http.NotFound)
}
func TestThirdGood3LoginRedirectNext(t *testing.T) {
	third(t, false, func(*note, *user) {}, func(*note) string { return "" },
		func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/login?next="+r.URL.Path, http.StatusSeeOther)
		})
}

// Like hole 1, but the allowed write visibly works on every note: the
// attack is recorded once per account and the route is not even listed.
func TestFixtureThirdHole5OnlyOnceSilent(t *testing.T) {
	faulty(t)
	f, done := map[[2]int]bool{}, map[int]bool{}
	third(t, true, func(n *note, u *user) {
		if n.owner == u.id {
			done[n.id] = true
			return
		}
		f[[2]int{n.owner, u.id}] = true
	},
		func(n *note) string {
			s := fmt.Sprintf("done=%v shared with:", done[n.id])
			for k := 1; k < 9; k++ {
				if f[[2]int{n.owner, k}] {
					s += fmt.Sprintf(" user%d", k)
				}
			}
			return s
		}, http.NotFound)
}
