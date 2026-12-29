// Package notes is a small application with a login form and real cookie sessions. guard.WithRules
// decides who gets in, and GoHardenX attacks it. It keeps everything in memory.
package notes

import (
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/guard"
	"github.com/synt0x-lab/gohardenx/route"
)

const (
	cookieName  = "session"
	sessionLife = time.Hour
	hashRounds  = 600_000
	maxBody     = 64 << 10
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
	rules  access.Rules
	rounds int
	// listed says whether a note is in the list of a user. guard does not check what a list shows, so
	// this is a defence of the application itself. Only a test replaces it.
	listed func(n *note, userID string) bool

	mu       sync.Mutex
	users    map[int]*user
	notes    map[int]*note
	sessions map[[sha256.Size]byte]session // by the hash of the token
	lastID   int
}

// New returns the application.
func New() *App { return newApp(hashRounds) }

func newApp(rounds int) *App {
	a := &App{
		rounds: rounds, listed: belongsTo,
		users: map[int]*user{}, notes: map[int]*note{}, sessions: map[[sha256.Size]byte]session{},
	}
	a.mux.HandleFunc("GET /healthz", a.healthy)
	a.mux.HandleFunc("GET /login", a.showLogin)
	a.mux.HandleFunc("POST /login", a.login)
	a.mux.HandleFunc("POST /logout", a.logout)
	a.mux.HandleFunc("GET /account", a.account)
	a.mux.HandleFunc("POST /password", a.changePassword)
	a.mux.HandleFunc("GET /mine", a.listNotes)
	a.mux.HandleFunc("GET /notes/{id}", a.showNote)
	a.mux.HandleFunc("POST /notes/{id}", a.editNote)
	a.mux.HandleFunc("DELETE /notes/{id}", a.deleteNote)
	a.mux.HandleFunc("GET /admin/users", a.listUsers)
	a.mux.HandleFunc("DELETE /admin/users/{id}", a.deleteUser)

	// The application obeys this list, and the test reads the same one.
	a.rules = access.Rules{
		"GET /healthz":             access.Public,
		"GET /login":               access.Public,
		"POST /login":              access.Public,
		"POST /logout":             access.SignedIn,
		"GET /account":             access.SignedIn,
		"POST /password":           access.SignedIn,
		"GET /mine":                access.SignedIn,
		"GET /notes/{id}":          access.AnyOf(access.Owner("note"), access.Roles("admin")),
		"POST /notes/{id}":         access.Owner("note"),
		"DELETE /notes/{id}":       access.Owner("note"),
		"GET /admin/users":         access.Roles("admin").On("user"),
		"DELETE /admin/users/{id}": access.Roles("admin").On("user"),
	}
	return a
}

// hosts are the names under which browsers open the application.
var hosts = []string{"notes.example.com", "localhost"}

// Server returns what a program starts, with the whole application. Call it or Handler, and only once.
func (a *App) Server(addr string) (*http.Server, error) {
	h, err := a.Handler()
	if err != nil {
		return nil, err
	}
	return guard.Server(addr, h), nil
}

// Handler returns the whole application without a server.
func (a *App) Handler() (http.Handler, error) {
	return guard.WithRules(&a.mux, guard.Config{
		Basics: guard.Basics{
			MaxBody: maxBody, Refuse: refuse, Hosts: hosts,
			Off: []guard.Off{{Defence: "host", Route: "GET /healthz", Reason: "the load balancer asks by IP address"}},
		},
		Rules: a.rules,
		Roles: []string{"user", "admin"},
		User:  a.whoSent,
		Owns:  guard.Owns{"note": a.ownsNote},
	})
}

// healthy tells a load balancer that the application runs. It says nothing else, because everybody may ask.
func (a *App) healthy(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }

// refuse sends somebody without a login to the form.
func refuse(w http.ResponseWriter, r *http.Request, status int) {
	if status == http.StatusUnauthorized {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	http.Error(w, http.StatusText(status), status)
}

// whoSent finds the user of a session. The zero User is a visitor.
func (a *App) whoSent(r *http.Request) (guard.User, error) {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return guard.User{}, nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[sha256.Sum256([]byte(c.Value))]
	if !ok || !time.Now().Before(s.expires) {
		return guard.User{}, nil
	}
	u := a.users[s.user]
	if u == nil {
		return guard.User{}, nil
	}
	return guard.User{ID: strconv.Itoa(u.id), Roles: []string{u.role}}, nil
}

func (a *App) ownsNote(_ context.Context, u guard.User, id map[string]string) (bool, error) {
	n := a.findNote(id["id"])
	return n != nil && belongsTo(n, u.ID), nil
}

func belongsTo(n *note, userID string) bool { return strconv.Itoa(n.owner) == userID }

// user returns a copy of the user who sent the request, as guard found out. It is empty if somebody
// has deleted the account since then.
func (a *App) user(r *http.Request) user {
	id, _ := strconv.Atoi(guard.UserOf(r).ID)
	a.mu.Lock()
	defer a.mu.Unlock()
	if u := a.users[id]; u != nil {
		return *u
	}
	return user{}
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

var pages = template.Must(template.New("").Parse(`
{{define "login"}}<!doctype html><title>Sign in</title>
<form method="post" action="/login"><input name="name"><input name="password" type="password"><button>Sign in</button></form>{{end}}
{{define "account"}}<!doctype html><title>Account</title><p>Your account: {{.}}</p>{{end}}
{{define "note"}}<!doctype html><title>Note</title><p>{{.}}</p>{{end}}
{{define "notes"}}<!doctype html><title>Notes</title><h1>Your notes</h1><ul>{{range .}}<li>{{.}}</li>{{end}}</ul>{{end}}
{{define "users"}}<!doctype html><title>Users</title><ul>{{range .}}<li>{{.}}</li>{{end}}</ul>{{end}}
`))

func render(w http.ResponseWriter, page string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = pages.ExecuteTemplate(w, page, data)
}

// readForm reads the form of a request. PostFormValue would not say that a body is too large, and
// return an empty text.
func readForm(w http.ResponseWriter, r *http.Request) bool {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "this is not a form, or it is too large", http.StatusBadRequest)
		return false
	}
	return true
}

func (a *App) showLogin(w http.ResponseWriter, _ *http.Request) { render(w, "login", nil) }

func (a *App) login(w http.ResponseWriter, r *http.Request) {
	if !readForm(w, r) {
		return
	}
	name, password := r.PostForm.Get("name"), r.PostForm.Get("password")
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
	http.SetCookie(w, guard.Cookie(cookieName, token, sessionLife))
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

func (a *App) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(cookieName); err == nil {
		a.mu.Lock()
		delete(a.sessions, sha256.Sum256([]byte(c.Value)))
		a.mu.Unlock()
	}
	http.SetCookie(w, guard.Cookie(cookieName, "", -1))
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (a *App) account(w http.ResponseWriter, r *http.Request) { render(w, "account", a.user(r).email) }

// changePassword ends every session of the user.
func (a *App) changePassword(w http.ResponseWriter, r *http.Request) {
	if !readForm(w, r) {
		return
	}
	u := a.user(r)
	if subtle.ConstantTimeCompare(a.hash(r.PostForm.Get("current"), u.salt), u.hash) != 1 {
		http.Error(w, "wrong password", http.StatusUnprocessableEntity)
		return
	}
	next := r.PostForm.Get("new")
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

// findNote returns a copy of the note with the number in the address, or nil.
func (a *App) findNote(number string) *note {
	id, err := strconv.Atoi(number)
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

func (a *App) showNote(w http.ResponseWriter, r *http.Request) {
	n := a.findNote(r.PathValue("id"))
	if n == nil {
		refuse(w, r, http.StatusNotFound)
		return
	}
	render(w, "note", n.text)
}

func (a *App) listNotes(w http.ResponseWriter, r *http.Request) {
	id := guard.UserOf(r).ID
	a.mu.Lock()
	var texts []string
	for _, n := range a.notes {
		if a.listed(n, id) {
			texts = append(texts, n.text)
		}
	}
	a.mu.Unlock()
	slices.Sort(texts)
	render(w, "notes", texts)
}

func (a *App) editNote(w http.ResponseWriter, r *http.Request) {
	if !readForm(w, r) {
		return
	}
	n := a.findNote(r.PathValue("id"))
	if n == nil {
		refuse(w, r, http.StatusNotFound)
		return
	}
	text := r.PostForm.Get("text")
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

func (a *App) deleteNote(w http.ResponseWriter, r *http.Request) {
	n := a.findNote(r.PathValue("id"))
	if n == nil {
		refuse(w, r, http.StatusNotFound)
		return
	}
	a.mu.Lock()
	delete(a.notes, n.id)
	a.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (a *App) listUsers(w http.ResponseWriter, _ *http.Request) {
	a.mu.Lock()
	names := make([]string, 0, len(a.users))
	for _, x := range a.users {
		names = append(names, x.name)
	}
	a.mu.Unlock()
	slices.Sort(names)
	render(w, "users", names)
}

func (a *App) deleteUser(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.PathValue("id"))
	a.mu.Lock()
	defer a.mu.Unlock()
	if err != nil || a.users[id] == nil {
		refuse(w, r, http.StatusNotFound)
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
