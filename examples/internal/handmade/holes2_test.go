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

func own(a *testApp, w http.ResponseWriter, r *http.Request, u *user, foreign, missing func()) *note {
	n := a.findNote(r)
	if n == nil {
		missing()
		return nil
	}
	if n.owner != u.id {
		foreign()
		return nil
	}
	return n
}

// N1: the reason is glued to a random id: "forbidden-<id>" or "missing-<id>".
func TestFixtureNew1ReasonGluedToRandom(t *testing.T) {
	faulty(t)
	a := newTestApp(defaultGuards())
	a.mux.HandleFunc("GET /api/notes/{id}", a.signedIn(func(w http.ResponseWriter, r *http.Request, u *user) {
		n := own(a, w, r, u,
			func() { jsonErr(w, http.StatusNotFound, "forbidden-"+rand.Text()) },
			func() { jsonErr(w, http.StatusNotFound, "missing-"+rand.Text()) })
		if n != nil {
			_, _ = fmt.Fprint(w, n.text)
		}
	}))
	s := a.spec()
	s.Rules["GET /api/notes/{id}"] = access.Owner("note")
	attack.Run(t, s)
}

// N2: publishes first, refuses afterwards. The marker does not change.
func TestFixtureNew2ChangesAnotherField(t *testing.T) {
	faulty(t)
	a := newTestApp(defaultGuards())
	public := map[int]bool{}
	a.mux.HandleFunc("POST /notes/{id}/publish", a.signedIn(func(w http.ResponseWriter, r *http.Request, u *user) {
		if n := a.findNote(r); n != nil {
			public[n.id] = true
		}
		n := own(a, w, r, u, func() { http.NotFound(w, r) }, func() { http.NotFound(w, r) })
		if n != nil {
			_, _ = fmt.Fprint(w, "note published")
		}
	}))
	a.mux.HandleFunc("GET /api/notes/{id}", a.signedIn(func(w http.ResponseWriter, r *http.Request, u *user) {
		n := own(a, w, r, u, func() { http.NotFound(w, r) }, func() { http.NotFound(w, r) })
		if n != nil {
			_, _ = fmt.Fprintf(w, "%s public=%v", n.text, public[n.id])
		}
	}))
	s := a.spec()
	s.Rules["GET /api/notes/{id}"] = access.Owner("note")
	s.Rules["POST /notes/{id}/publish"] = access.Owner("note")
	s.Requests["POST /notes/{id}/publish"] = attack.Request{Shows: "note published"}
	o := s.Objects["note"]
	o.Read = "GET /api/notes/{id}"
	s.Objects["note"] = o
	attack.Run(t, s)
}

// N3: no Read is given, so a write that is refused too late goes unseen.
func TestFixtureNew3NoRead(t *testing.T) {
	faulty(t)
	a := newTestApp(defaultGuards())
	a.mux.HandleFunc("PUT /api/notes/{id}", a.signedIn(func(w http.ResponseWriter, r *http.Request, u *user) {
		if n := a.findNote(r); n != nil {
			a.mu.Lock()
			a.notes[n.id].text = r.PostFormValue("text")
			a.mu.Unlock()
		}
		n := own(a, w, r, u, func() { http.NotFound(w, r) }, func() { http.NotFound(w, r) })
		if n != nil {
			_, _ = fmt.Fprint(w, "note saved")
		}
	}))
	s := a.spec()
	s.Rules["PUT /api/notes/{id}"] = access.Owner("note")
	s.Requests["PUT /api/notes/{id}"] = attack.Request{Body: s.Requests["POST /notes/{id}"].Body, Shows: "note saved"}
	o := s.Objects["note"]
	o.Read = ""
	s.Objects["note"] = o
	s.Requests["POST /notes/{id}"] = attack.Request{Body: s.Requests["POST /notes/{id}"].Body}
	attack.Run(t, s)
}

// N4: redirects to the login, with data of the object in the query.
func TestFixtureNew4DataInRedirect(t *testing.T) {
	faulty(t)
	a := newTestApp(defaultGuards())
	a.mux.HandleFunc("PUT /admin/notes/{id}", a.signedIn(func(w http.ResponseWriter, r *http.Request, u *user) {
		n := a.findNote(r)
		if n == nil {
			http.NotFound(w, r)
			return
		}
		if u.role != "admin" {
			http.Redirect(w, r, fmt.Sprintf("/login?owner_email=user%d@corp.test", n.owner), http.StatusSeeOther)
			return
		}
		a.mu.Lock()
		a.notes[n.id].text = r.PostFormValue("text")
		a.mu.Unlock()
	}))
	s := a.spec()
	s.Rules["PUT /admin/notes/{id}"] = access.Roles("admin").On("note")
	s.Requests["PUT /admin/notes/{id}"] = s.Requests["POST /notes/{id}"]
	attack.Run(t, s)
}

func okApp(t *testing.T, miss func(w http.ResponseWriter)) {
	a := newTestApp(defaultGuards())
	a.mux.HandleFunc("GET /api/notes/{id}", a.signedIn(func(w http.ResponseWriter, r *http.Request, u *user) {
		n := own(a, w, r, u, func() { miss(w) }, func() { miss(w) })
		if n != nil {
			_, _ = fmt.Fprint(w, n.text)
		}
	}))
	s := a.spec()
	s.Rules["GET /api/notes/{id}"] = access.Owner("note")
	attack.Run(t, s)
}

// The following applications are correct: they should be green.
func TestGood1RequestIDAndTime(t *testing.T) {
	now := ticking()
	okApp(t, func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = fmt.Fprintf(w, `{"error":"not_found","request_id":"%s","time":"%s"}`, rand.Text(), now().Format(time.RFC3339Nano))
	})
}
func TestGood2Counter(t *testing.T) {
	c := 95
	okApp(t, func(w http.ResponseWriter) {
		c++
		w.WriteHeader(http.StatusNotFound)
		_, _ = fmt.Fprintf(w, "not found, request %d", c)
	})
}
func TestFixtureGood3RandomMessage(t *testing.T) {
	faulty(t) // correct, but it cannot be judged
	m := []string{"nothing here", "we looked everywhere", "gone fishing"}
	i := 0
	okApp(t, func(w http.ResponseWriter) {
		i++
		w.WriteHeader(http.StatusNotFound)
		_, _ = fmt.Fprint(w, m[i%3])
	})
}
