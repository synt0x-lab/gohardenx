// Package start is the application in the README: notes that belong to somebody, and a page
// for administrators. Everything is kept in memory.
package start

import (
	"crypto/rand"
	"fmt"
	"html"
	"net/http"
	"strconv"
	"sync"

	"github.com/synt0x-lab/gohardenx/route"
)

type user struct{ name, email, role string }

type note struct{ owner, text string }

type app struct {
	mux route.Mux

	mu       sync.Mutex
	users    map[string]user
	notes    map[int]note
	sessions map[string]string // the user of each session

	// Decisions that keep people out. Only tests replace them.
	ownsNote func(user, note) bool
	isAdmin  func(user) bool
}

func newApp() *app {
	a := &app{
		users: map[string]user{}, notes: map[int]note{}, sessions: map[string]string{},
		ownsNote: func(u user, n note) bool { return n.owner == u.name },
		isAdmin:  func(u user) bool { return u.role == "admin" },
	}
	a.mux.HandleFunc("GET /account", a.signedIn(a.account))
	a.mux.HandleFunc("GET /notes/{id}", a.signedIn(a.readNote))
	a.mux.HandleFunc("POST /notes/{id}", a.signedIn(a.editNote))
	a.mux.HandleFunc("GET /admin/users", a.signedIn(a.listUsers))
	return a
}

// ServeHTTP is what a server and the tests use.
func (a *app) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Content-Security-Policy", "default-src 'none'; form-action 'self'")
	h.Set("Cache-Control", "no-store")
	http.NewCrossOriginProtection().Handler(&a.mux).ServeHTTP(w, r)
}

func (a *app) signedIn(next func(http.ResponseWriter, *http.Request, user)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("session")
		if err != nil {
			http.Error(w, "please sign in", http.StatusUnauthorized)
			return
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		u, ok := a.users[a.sessions[c.Value]]
		if !ok {
			http.Error(w, "please sign in", http.StatusUnauthorized)
			return
		}
		next(w, r, u)
	}
}

func (a *app) account(w http.ResponseWriter, _ *http.Request, u user) { page(w, u.email) }

func (a *app) readNote(w http.ResponseWriter, r *http.Request, u user) {
	id, _ := strconv.Atoi(r.PathValue("id"))
	n, ok := a.notes[id]
	if !ok || !a.ownsNote(u, n) {
		http.NotFound(w, r)
		return
	}
	page(w, n.text)
}

func (a *app) editNote(w http.ResponseWriter, r *http.Request, u user) {
	id, _ := strconv.Atoi(r.PathValue("id"))
	n, ok := a.notes[id]
	if !ok || !a.ownsNote(u, n) {
		http.NotFound(w, r)
		return
	}
	n.text = r.PostFormValue("text")
	a.notes[id] = n
	page(w, n.text)
}

func (a *app) listUsers(w http.ResponseWriter, r *http.Request, u user) {
	if !a.isAdmin(u) {
		http.NotFound(w, r)
		return
	}
	for _, u := range a.users {
		page(w, u.email)
	}
}

func page(w http.ResponseWriter, text string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = fmt.Fprintf(w, "<!doctype html><title>Notes</title><p>%s</p>", html.EscapeString(text))
}

// startSession is what the login calls after it has checked the password.
func (a *app) startSession(name string) *http.Cookie {
	a.mu.Lock()
	defer a.mu.Unlock()
	token := rand.Text()
	a.sessions[token] = name
	return &http.Cookie{Name: "session", Value: token, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
}

func (a *app) addUser(name, role string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.users[name] = user{name, name + "@example.test", role}
}

func (a *app) addNote(owner, text string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	id := len(a.notes) + 1
	a.notes[id] = note{owner, text}
	return id
}
