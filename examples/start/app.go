// Package start is the application in the README: notes that belong to somebody, and a page
// for administrators. Everything is kept in memory.
//
// To begin with it, copy app.go, security_test.go, defences_test.go and testdata/permissions.json. The
// other files are about GoHardenX itself, and most of them work only in its repository.
package start

import (
	"context"
	"crypto/rand"
	"fmt"
	"html"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/guard"
	"github.com/synt0x-lab/gohardenx/route"
)

type user struct{ name, email, role string }

type note struct{ owner, text string }

type app struct {
	mux   route.Mux
	rules access.Rules

	mu       sync.Mutex
	users    map[string]user
	notes    map[int]note
	sessions map[string]session // by the value of the cookie
}

type session struct {
	user    string
	expires time.Time
}

const sessionLife = 12 * time.Hour

func newApp() *app {
	a := &app{users: map[string]user{}, notes: map[int]note{}, sessions: map[string]session{}}
	a.mux.HandleFunc("GET /account", a.account)
	a.mux.HandleFunc("GET /notes/{id}", a.readNote)
	a.mux.HandleFunc("POST /notes/{id}", a.editNote)
	a.mux.HandleFunc("GET /admin/users", a.listUsers)

	// Who may use each route. The application obeys this list, and the test reads the same one. So
	// the test cannot know whether a rule is what you want: read each line.
	a.rules = access.Rules{
		"GET /account":     access.SignedIn,
		"GET /notes/{id}":  access.Owner("note"),
		"POST /notes/{id}": access.Owner("note"),
		"GET /admin/users": access.Roles("admin"),
	}
	return a
}

// hosts are the names under which browsers open the application. Without localhost, a program on your own
// computer would answer with 421 there.
var hosts = []string{"notes.example.com", "localhost"}

// newServer is what the program starts and what the test attacks, so both have the same time limits.
func newServer(h http.Handler) *http.Server {
	return guard.Server(":8080", h)
}

// handler returns the application for newServer. A request reaches its route only if the rule allows it.
// Call it once, after the last route. A route without a rule is an error.
func (a *app) handler() (http.Handler, error) {
	return guard.WithRules(&a.mux, a.config())
}

func (a *app) config() guard.Config {
	return guard.Config{
		Basics: guard.Basics{Hosts: hosts},
		Rules:  a.rules,
		Roles:  []string{"user", "admin"},
		User:   a.whoSent,
		Owns:   guard.Owns{"note": a.ownsNote},
	}
}

// whoSent finds out who sent a request. The zero User is a visitor.
func (a *app) whoSent(r *http.Request) (guard.User, error) {
	c, err := r.Cookie("session")
	if err != nil {
		return guard.User{}, nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.sessions[c.Value]
	u, ok := a.users[s.user]
	if !ok || !time.Now().Before(s.expires) {
		return guard.User{}, nil
	}
	return guard.User{ID: u.name, Roles: []string{u.role}}, nil
}

// ownsNote says whether the note in the address belongs to the user. id has what stands for {id}.
func (a *app) ownsNote(_ context.Context, u guard.User, id map[string]string) (bool, error) {
	number, _ := strconv.Atoi(id["id"])
	a.mu.Lock()
	defer a.mu.Unlock()
	n, ok := a.notes[number]
	return ok && n.owner == u.ID, nil
}

func (a *app) account(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	page(w, "Your account: "+a.users[guard.UserOf(r).ID].email)
}

func (a *app) readNote(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.Atoi(r.PathValue("id"))
	a.mu.Lock()
	defer a.mu.Unlock()
	n, ok := a.notes[id]
	if !ok {
		http.NotFound(w, r)
		return
	}
	page(w, n.text)
}

func (a *app) editNote(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil { // also if the body is too large, which PostFormValue does not say
		http.Error(w, "this is not a form, or it is too large", http.StatusBadRequest)
		return
	}
	id, _ := strconv.Atoi(r.PathValue("id"))
	a.mu.Lock()
	defer a.mu.Unlock()
	n, ok := a.notes[id]
	if !ok {
		http.NotFound(w, r)
		return
	}
	n.text = r.PostForm.Get("text")
	a.notes[id] = n
	page(w, n.text)
}

func (a *app) listUsers(w http.ResponseWriter, _ *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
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
	a.sessions[token] = session{name, time.Now().Add(sessionLife)}
	return guard.Cookie("session", token, sessionLife)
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
