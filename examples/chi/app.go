// Package app is a small application with chi, in the usual way: middleware for the
// login, one for the owner of a note, and a router of its own for administrators.
// guard.WithoutRules does what is the same in every application: headers, no-store, the check
// against other sites, and the limit for bodies.
package app

import (
	"context"
	"encoding/json"
	"html/template"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"github.com/synt0x-lab/gohardenx/examples/internal/store"
	"github.com/synt0x-lab/gohardenx/guard"
)

// App is the application.
type App struct {
	Store  *store.Store
	Router *chi.Mux // the routes alone; a server needs Handler
}

// guards are the decisions that keep people out. Only tests replace them.
type guards struct {
	mayRead, mayWrite func(store.User, store.Note) bool
	isAdmin           func(store.User) bool
}

func defaultGuards() guards {
	return guards{
		mayRead:  func(u store.User, n store.Note) bool { return n.Owner == u.ID || u.Role == "admin" },
		mayWrite: func(u store.User, n store.Note) bool { return n.Owner == u.ID },
		isAdmin:  func(u store.User) bool { return u.Role == "admin" },
	}
}

// New returns the application.
func New() *App { return build(defaultGuards()) }

// maxBody is enough for every form of this application.
const maxBody = 64 << 10

// Handler is what a server and the tests use. Who may open a page is still up to the router.
func (a *App) Handler() (http.Handler, error) {
	return guard.WithoutRules(a.Router, guard.Basics{MaxBody: maxBody})
}

func build(g guards) *App {
	a := &App{Store: store.New(), Router: chi.NewRouter()}
	r := a.Router
	r.Use(middleware.Recoverer)
	r.Get("/login", func(w http.ResponseWriter, _ *http.Request) { render(w, "login", nil) })
	r.Post("/login", a.login)
	r.Group(func(r chi.Router) {
		r.Use(a.signedIn)
		r.Post("/logout", a.logout)
		r.Get("/account", func(w http.ResponseWriter, r *http.Request) { render(w, "text", user(r).Email) })
		r.Get("/notes", func(w http.ResponseWriter, r *http.Request) {
			var own []string
			for _, n := range a.Store.Notes() {
				if g.mayWrite(user(r), n) {
					own = append(own, n.Text)
				}
			}
			render(w, "list", own)
		})
		r.Route("/notes/{id:[0-9]+}", func(r chi.Router) {
			r.With(a.note(g.mayRead)).Get("/", func(w http.ResponseWriter, r *http.Request) { render(w, "text", note(r).Text) })
			r.With(a.note(g.mayWrite)).Post("/", a.edit)
			r.With(a.note(g.mayWrite)).Delete("/", func(w http.ResponseWriter, r *http.Request) {
				a.Store.DeleteNote(note(r).ID)
				w.WriteHeader(http.StatusNoContent)
			})
		})
		r.With(a.note(g.mayRead)).Get("/export/{id}.json", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(note(r))
		})
		r.Mount("/admin", a.admin(g))
	})
	return a
}

// admin has routes for administrators only.
func (a *App) admin(g guards) http.Handler {
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !g.isAdmin(user(r)) {
				http.NotFound(w, r)
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	r.Get("/", func(w http.ResponseWriter, _ *http.Request) { render(w, "text", "Administration") })
	r.Get("/users", func(w http.ResponseWriter, _ *http.Request) {
		var names []string
		for _, u := range a.Store.Users() {
			names = append(names, u.Name)
		}
		render(w, "list", names)
	})
	return r
}

type key int

const (
	userKey key = iota
	noteKey
)

func user(r *http.Request) store.User { u, _ := r.Context().Value(userKey).(store.User); return u }
func note(r *http.Request) store.Note { n, _ := r.Context().Value(noteKey).(store.Note); return n }

func (a *App) signedIn(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("session")
		if err != nil {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		u, ok := a.Store.SessionUser(c.Value)
		if !ok {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userKey, u)))
	})
}

// note loads the note in the path. A foreign one looks like a missing one.
func (a *App) note(allowed func(store.User, store.Note) bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id, err := strconv.Atoi(chi.URLParam(r, "id"))
			n, ok := a.Store.Note(id)
			if err != nil || !ok || !allowed(user(r), n) {
				http.NotFound(w, r)
				return
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), noteKey, n)))
		})
	}
}

func (a *App) edit(w http.ResponseWriter, r *http.Request) {
	if !readForm(w, r) {
		return
	}
	text := strings.TrimSpace(r.PostForm.Get("text"))
	if text == "" {
		http.Error(w, "text is required", http.StatusUnprocessableEntity)
		return
	}
	a.Store.EditNote(note(r).ID, text)
	http.Redirect(w, r, "/notes", http.StatusSeeOther)
}

func (a *App) login(w http.ResponseWriter, r *http.Request) {
	if !readForm(w, r) {
		return
	}
	u, ok := a.Store.SignIn(r.PostForm.Get("name"), r.PostForm.Get("password"))
	if !ok {
		http.Error(w, "wrong name or password", http.StatusUnauthorized)
		return
	}
	http.SetCookie(w, guard.Cookie("session", a.Store.StartSession(u.ID), store.SessionLife))
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

func (a *App) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("session"); err == nil {
		a.Store.EndSession(c.Value)
	}
	http.SetCookie(w, guard.Cookie("session", "", -1))
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// readForm says so if a body is too large. PostFormValue would return an empty text.
func readForm(w http.ResponseWriter, r *http.Request) bool {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "this is not a form, or it is too large", http.StatusBadRequest)
		return false
	}
	return true
}

var pages = template.Must(template.New("").Parse(`
{{define "login"}}<!doctype html><title>Sign in</title>
<form method="post" action="/login"><input name="name"><input name="password" type="password"><button>Sign in</button></form>{{end}}
{{define "text"}}<!doctype html><title>Notes</title><p>{{.}}</p>{{end}}
{{define "list"}}<!doctype html><title>Notes</title><ul>{{range .}}<li>{{.}}</li>{{end}}</ul>{{end}}
`))

func render(w http.ResponseWriter, page string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = pages.ExecuteTemplate(w, page, data)
}
