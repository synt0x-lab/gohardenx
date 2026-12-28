package handmade

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/attack"
)

// Holes that an earlier version called green. TestFixtures checks them.

func jsonErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// H1: error codes tell a foreign note from a missing one.
func TestFixtureHole1ErrorCodes(t *testing.T) {
	faulty(t)
	a := newTestApp(defaultGuards())
	a.mux.HandleFunc("GET /api/notes/{id}", a.signedIn(func(w http.ResponseWriter, r *http.Request, u *user) {
		n := a.findNote(r)
		switch {
		case n == nil:
			jsonErr(w, 404, "resource_not_found")
		case n.owner != u.id:
			jsonErr(w, 404, "insufficient_permissions")
		default:
			_ = json.NewEncoder(w).Encode(n.text)
		}
	}))
	s := a.spec()
	s.Rules["GET /api/notes/{id}"] = access.Owner("note")
	attack.Run(t, s)
}

// H1b: the control, same with short codes. Must FAIL.
func TestFixtureControl1ShortCodes(t *testing.T) {
	faulty(t)
	a := newTestApp(defaultGuards())
	a.mux.HandleFunc("GET /api/notes/{id}", a.signedIn(func(w http.ResponseWriter, r *http.Request, u *user) {
		n := a.findNote(r)
		switch {
		case n == nil:
			jsonErr(w, 404, "missing")
		case n.owner != u.id:
			jsonErr(w, 404, "forbidden")
		default:
			_ = json.NewEncoder(w).Encode(n.text)
		}
	}))
	s := a.spec()
	s.Rules["GET /api/notes/{id}"] = access.Owner("note")
	attack.Run(t, s)
}

// H2: an admin page gives everybody the addresses, only the names are hidden.
func TestFixtureHole2PartialAdminData(t *testing.T) {
	faulty(t)
	a := newTestApp(defaultGuards())
	a.mux.HandleFunc("GET /admin/export", a.signedIn(func(w http.ResponseWriter, r *http.Request, u *user) {
		a.mu.Lock()
		defer a.mu.Unlock()
		for _, x := range a.users {
			if u.role == "admin" {
				_, _ = w.Write([]byte(x.name + " "))
			}
			_, _ = w.Write([]byte("hash=" + string(x.role) + ";secret-of-user\n"))
		}
	}))
	s := a.spec()
	s.Rules["GET /admin/export"] = access.Roles("admin").On("user")
	attack.Run(t, s)
}

// H3: RevealsExistence, and the owner check only hides the text.
func TestFixtureHole3Reveals(t *testing.T) {
	faulty(t)
	a := newTestApp(defaultGuards())
	a.mux.HandleFunc("GET /api/notes/{id}", a.signedIn(func(w http.ResponseWriter, r *http.Request, u *user) {
		n := a.findNote(r)
		if n == nil {
			http.NotFound(w, r)
			return
		}
		text := n.text
		if n.owner != u.id {
			text = ""
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"text": text, "owner": n.owner, "card": "4111"})
	}))
	s := a.spec()
	s.Rules["GET /api/notes/{id}"] = access.Owner("note").RevealsExistence()
	attack.Run(t, s)
}

// H4: a refused admin write still prints the object.
func TestFixtureHole4WriteLeaks(t *testing.T) {
	faulty(t)
	a := newTestApp(defaultGuards())
	a.mux.HandleFunc("PUT /admin/notes/{id}", a.signedIn(func(w http.ResponseWriter, r *http.Request, u *user) {
		n := a.findNote(r)
		if n == nil {
			http.NotFound(w, r)
			return
		}
		if u.role != "admin" {
			http.Error(w, "you may not change: "+n.text, http.StatusForbidden)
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

// H5: a GET link deletes first and refuses afterwards.
func TestFixtureHole5GetDeletes(t *testing.T) {
	faulty(t)
	a := newTestApp(defaultGuards())
	a.mux.HandleFunc("GET /notes/{id}/delete", a.signedIn(func(w http.ResponseWriter, r *http.Request, u *user) {
		n := a.findNote(r)
		if n == nil {
			http.NotFound(w, r)
			return
		}
		a.mu.Lock()
		delete(a.notes, n.id)
		a.mu.Unlock()
		if n.owner != u.id {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte("note deleted"))
	}))
	s := a.spec()
	s.Rules["GET /notes/{id}/delete"] = access.Owner("note")
	s.Requests["GET /notes/{id}/delete"] = attack.Request{Shows: "note deleted"}
	attack.Run(t, s)
}

func list(a *testApp, leak bool) http.HandlerFunc {
	return a.signedIn(func(w http.ResponseWriter, r *http.Request, u *user) {
		a.mu.Lock()
		defer a.mu.Unlock()
		for i := 0; i <= a.lastID; i++ {
			if n := a.notes[i]; n != nil && (leak || n.owner == u.id) {
				_, _ = w.Write([]byte(n.text + "\n"))
			}
		}
	})
}

// L1 must PASS, L2 must FAIL: leaks in lists.
func TestList1Good(t *testing.T) {
	a := newTestApp(defaultGuards())
	a.mux.HandleFunc("GET /notes", list(a, false))
	s := a.spec()
	s.Rules["GET /notes"] = access.Owner("note")
	attack.Run(t, s)
}
func TestFixtureList2Leaks(t *testing.T) {
	faulty(t)
	a := newTestApp(defaultGuards())
	a.mux.HandleFunc("GET /notes", list(a, true))
	s := a.spec()
	s.Rules["GET /notes"] = access.Owner("note")
	attack.Run(t, s)
}
