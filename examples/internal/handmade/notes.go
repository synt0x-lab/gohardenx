// Package handmade is the application of examples/notes, but it has each defence in its own code. The
// attacks of gohardenx are tried on it with holes that package guard would close. It keeps everything
// in memory.
package handmade

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"html/template"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/synt0x-lab/gohardenx/route"
)

const (
	cookieName   = "session"
	sessionLife  = time.Hour
	hashRounds   = 600_000
	maxBodyBytes = 64 << 10
)

type user struct {
	id    int
	name  string
	email string
	role  string
	salt  []byte
	hash  []byte
}

type note struct {
	id    int
	owner int
	text  string
}

type session struct {
	user    int
	expires time.Time
}

// App is the application.
type App struct {
	mux    route.Mux
	guards guards
	rounds int

	mu       sync.Mutex
	users    map[int]*user
	notes    map[int]*note
	sessions map[[sha256.Size]byte]session // by the hash of the token
	lastID   int
}

// guards are the decisions that keep people out. Tests replace single ones to
// see whether anything notices; this package itself has no way to do that.
type guards struct {
	ownsNote func(*user, *note) bool
	isAdmin  func(*user) bool
	// refuse answers somebody who may not see a page or an object.
	refuse func(http.ResponseWriter, *http.Request)
	// askLogin answers somebody without a login.
	askLogin func(http.ResponseWriter, *http.Request)
	// headers are set on every answer.
	headers func(http.Header)
	// sameOrigin refuses requests that write and come from other sites.
	sameOrigin func(http.Handler) http.Handler
	// flags protect the session cookie.
	flags func(*http.Cookie)
}

func defaultGuards() guards {
	return guards{
		ownsNote: func(u *user, n *note) bool { return n.owner == u.id },
		isAdmin:  func(u *user) bool { return u.role == "admin" },
		refuse:   http.NotFound,
		askLogin: func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
		},
		headers: func(h http.Header) {
			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("Referrer-Policy", "same-origin")
			h.Set("Content-Security-Policy", "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		},
		sameOrigin: func(h http.Handler) http.Handler { return http.NewCrossOriginProtection().Handler(h) },
		flags: func(c *http.Cookie) {
			c.Secure, c.HttpOnly, c.SameSite = true, true, http.SameSiteLaxMode
		},
	}
}

// New returns the application with every guard in place.
func New() *App { return newApp(defaultGuards(), hashRounds) }

func newApp(g guards, rounds int) *App {
	a := &App{
		guards: g, rounds: rounds,
		users: map[int]*user{}, notes: map[int]*note{}, sessions: map[[sha256.Size]byte]session{},
	}
	a.mux.HandleFunc("GET /login", a.showLogin)
	a.mux.HandleFunc("POST /login", a.login)
	a.mux.HandleFunc("POST /logout", a.signedIn(a.logout))
	a.mux.HandleFunc("GET /account", a.signedIn(a.account))
	a.mux.HandleFunc("POST /password", a.signedIn(a.changePassword))
	a.mux.HandleFunc("GET /mine", a.signedIn(a.listNotes))
	a.mux.HandleFunc("GET /notes/{id}", a.signedIn(a.showNote))
	a.mux.HandleFunc("POST /notes/{id}", a.signedIn(a.editNote))
	a.mux.HandleFunc("DELETE /notes/{id}", a.signedIn(a.deleteNote))
	a.mux.HandleFunc("GET /admin/users", a.signedIn(a.listUsers))
	a.mux.HandleFunc("DELETE /admin/users/{id}", a.signedIn(a.deleteUser))
	return a
}

// Handler returns the whole application.
func (a *App) Handler() http.Handler {
	h := a.guards.sameOrigin(http.MaxBytesHandler(&a.mux, maxBodyBytes))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.guards.headers(w.Header()) // first, so that errors have them too
		h.ServeHTTP(w, r)
	})
}

// Routes lists every route.
func (a *App) Routes() []string { return a.mux.Routes() }

func (a *App) hash(password string, salt []byte) []byte {
	h, err := pbkdf2.Key(sha256.New, password, salt, a.rounds, sha256.Size)
	if err != nil {
		panic(err) // only for sizes that FIPS mode rejects
	}
	return h
}

// AddUser creates a user and returns the number of the account.
func (a *App) AddUser(name, email, role, password string) int {
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	hash := a.hash(password, salt)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.lastID++
	a.users[a.lastID] = &user{id: a.lastID, name: name, email: email, role: role, salt: salt, hash: hash}
	return a.lastID
}

// AddNote creates a note of the user with the given number.
func (a *App) AddNote(owner int, text string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.lastID++
	a.notes[a.lastID] = &note{id: a.lastID, owner: owner, text: text}
	return a.lastID
}

func (a *App) signedIn(next func(http.ResponseWriter, *http.Request, *user)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		u := a.currentUser(r)
		if u == nil {
			a.guards.askLogin(w, r)
			return
		}
		next(w, r, u)
	}
}

func (a *App) currentUser(r *http.Request) *user {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[sha256.Sum256([]byte(c.Value))]
	if !ok || !time.Now().Before(s.expires) {
		return nil
	}
	u := a.users[s.user]
	if u == nil {
		return nil
	}
	c2 := *u
	return &c2
}

var pages = template.Must(template.New("").Parse(`
{{define "login"}}<!doctype html><title>Sign in</title>
<form method="post" action="/login"><input name="name"><input name="password" type="password"><button>Sign in</button></form>{{end}}
{{define "account"}}<!doctype html><title>Account</title><p>{{.}}</p>{{end}}
{{define "note"}}<!doctype html><title>Note</title><p>{{.}}</p>{{end}}
{{define "notes"}}<!doctype html><title>Notes</title><ul>{{range .}}<li>{{.}}</li>{{end}}</ul>{{end}}
{{define "users"}}<!doctype html><title>Users</title><ul>{{range .}}<li>{{.}}</li>{{end}}</ul>{{end}}
`))

func render(w http.ResponseWriter, page string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = pages.ExecuteTemplate(w, page, data)
}

func (a *App) showLogin(w http.ResponseWriter, _ *http.Request) { render(w, "login", nil) }

func (a *App) login(w http.ResponseWriter, r *http.Request) {
	name, password := r.PostFormValue("name"), r.PostFormValue("password")
	a.mu.Lock()
	var found user
	for _, u := range a.users {
		if u.name == name {
			found = *u
		}
	}
	a.mu.Unlock()
	// An unknown name costs the same time as a wrong password.
	ok := subtle.ConstantTimeCompare(a.hash(password, found.salt), found.hash) == 1
	if !ok {
		http.Error(w, "wrong name or password", http.StatusUnauthorized)
		return
	}
	token := rand.Text()
	a.mu.Lock()
	a.sessions[sha256.Sum256([]byte(token))] = session{user: found.id, expires: time.Now().Add(sessionLife)}
	a.mu.Unlock()
	c := &http.Cookie{Name: cookieName, Value: token, Path: "/", MaxAge: int(sessionLife.Seconds())}
	a.guards.flags(c)
	http.SetCookie(w, c)
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

func (a *App) logout(w http.ResponseWriter, r *http.Request, _ *user) {
	if c, err := r.Cookie(cookieName); err == nil {
		a.mu.Lock()
		delete(a.sessions, sha256.Sum256([]byte(c.Value)))
		a.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (a *App) account(w http.ResponseWriter, _ *http.Request, u *user) { render(w, "account", u.email) }

// changePassword ends every session of the user.
func (a *App) changePassword(w http.ResponseWriter, r *http.Request, u *user) {
	if subtle.ConstantTimeCompare(a.hash(r.PostFormValue("current"), u.salt), u.hash) != 1 {
		http.Error(w, "wrong password", http.StatusUnprocessableEntity)
		return
	}
	next := r.PostFormValue("new")
	if len(next) < 12 {
		http.Error(w, "the new password is too short", http.StatusUnprocessableEntity)
		return
	}
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	hash := a.hash(next, salt)
	a.mu.Lock()
	if stored := a.users[u.id]; stored != nil {
		stored.salt, stored.hash = salt, hash
	}
	a.endSessions(u.id)
	a.mu.Unlock()
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// endSessions needs the lock.
func (a *App) endSessions(userID int) {
	for k, s := range a.sessions {
		if s.user == userID {
			delete(a.sessions, k)
		}
	}
}

// findNote returns a copy of the note in the path, or nil.
func (a *App) findNote(r *http.Request) *note {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	n := a.notes[id]
	if n == nil {
		return nil
	}
	c := *n
	return &c
}

func (a *App) showNote(w http.ResponseWriter, r *http.Request, u *user) {
	n := a.findNote(r)
	if n == nil {
		http.NotFound(w, r)
		return
	}
	if !a.guards.ownsNote(u, n) && !a.guards.isAdmin(u) {
		a.guards.refuse(w, r)
		return
	}
	render(w, "note", n.text)
}

func (a *App) listNotes(w http.ResponseWriter, _ *http.Request, u *user) {
	a.mu.Lock()
	var texts []string
	for _, n := range a.notes {
		if a.guards.ownsNote(u, n) {
			texts = append(texts, n.text)
		}
	}
	a.mu.Unlock()
	slices.Sort(texts)
	render(w, "notes", texts)
}

func (a *App) editNote(w http.ResponseWriter, r *http.Request, u *user) {
	n := a.findNote(r)
	if n == nil {
		http.NotFound(w, r)
		return
	}
	if !a.guards.ownsNote(u, n) {
		a.guards.refuse(w, r)
		return
	}
	text := r.PostFormValue("text")
	if text == "" {
		http.Error(w, "text is required", http.StatusUnprocessableEntity)
		return
	}
	a.mu.Lock()
	if stored := a.notes[n.id]; stored != nil {
		stored.text = text
	}
	a.mu.Unlock()
	http.Redirect(w, r, fmt.Sprintf("/notes/%d", n.id), http.StatusSeeOther)
}

func (a *App) deleteNote(w http.ResponseWriter, r *http.Request, u *user) {
	n := a.findNote(r)
	if n == nil {
		http.NotFound(w, r)
		return
	}
	if !a.guards.ownsNote(u, n) {
		a.guards.refuse(w, r)
		return
	}
	a.mu.Lock()
	delete(a.notes, n.id)
	a.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (a *App) listUsers(w http.ResponseWriter, r *http.Request, u *user) {
	if !a.guards.isAdmin(u) {
		a.guards.refuse(w, r)
		return
	}
	a.mu.Lock()
	names := make([]string, 0, len(a.users))
	for _, x := range a.users {
		names = append(names, x.name)
	}
	a.mu.Unlock()
	slices.Sort(names)
	render(w, "users", names)
}

func (a *App) deleteUser(w http.ResponseWriter, r *http.Request, u *user) {
	if !a.guards.isAdmin(u) {
		a.guards.refuse(w, r)
		return
	}
	id, err := strconv.Atoi(r.PathValue("id"))
	a.mu.Lock()
	defer a.mu.Unlock()
	if err != nil || a.users[id] == nil {
		http.NotFound(w, r)
		return
	}
	delete(a.users, id)
	a.endSessions(id)
	for k, n := range a.notes {
		if n.owner == id {
			delete(a.notes, k)
		}
	}
	w.WriteHeader(http.StatusNoContent)
}
