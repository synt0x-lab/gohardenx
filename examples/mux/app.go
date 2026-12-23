// Package app is a small JSON service with gorilla/mux, in the usual way: subrouters with
// middleware for the login and for administrators.
package app

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/gorilla/mux"

	"github.com/synt0x-lab/gohardenx/examples/internal/store"
)

// App is the application.
type App struct {
	Store  *store.Store
	Router *mux.Router
}

// guards are the decisions that keep people out. Only tests replace them.
type guards struct {
	mayRead, mayWrite func(store.User, store.Note) bool
	isAdmin           func(store.User) bool
	sameOrigin        func(http.Handler) http.Handler
}

func defaultGuards() guards {
	return guards{
		mayRead:    func(u store.User, n store.Note) bool { return n.Owner == u.ID || u.Role == "admin" },
		mayWrite:   func(u store.User, n store.Note) bool { return n.Owner == u.ID },
		isAdmin:    func(u store.User) bool { return u.Role == "admin" },
		sameOrigin: http.NewCrossOriginProtection().Handler,
	}
}

// New returns the application.
func New() *App { return build(defaultGuards()) }

func build(g guards) *App {
	a := &App{Store: store.New(), Router: mux.NewRouter()}
	r := a.Router
	r.Use(headers, mux.MiddlewareFunc(g.sameOrigin), func(next http.Handler) http.Handler { return http.MaxBytesHandler(next, 64<<10) })
	r.HandleFunc("/login", a.login).Methods(http.MethodPost)

	in := r.NewRoute().Subrouter()
	in.Use(a.signedIn)
	in.HandleFunc("/logout", a.logout).Methods(http.MethodPost)
	in.HandleFunc("/account", func(w http.ResponseWriter, r *http.Request) {
		write(w, map[string]string{"email": user(r).Email})
	}).Methods(http.MethodGet)
	in.HandleFunc("/notes", func(w http.ResponseWriter, r *http.Request) {
		own := []store.Note{}
		for _, n := range a.Store.Notes() {
			if g.mayWrite(user(r), n) {
				own = append(own, n)
			}
		}
		write(w, own)
	}).Methods(http.MethodGet)

	one := in.Path("/notes/{id:[0-9]+}").Subrouter()
	one.Handle("", a.note(g.mayRead)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { write(w, note(r)) }))).Methods(http.MethodGet)
	one.Handle("", a.note(g.mayWrite)(http.HandlerFunc(a.edit))).Methods(http.MethodPost, http.MethodPut)
	one.Handle("", a.note(g.mayWrite)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.Store.DeleteNote(note(r).ID)
		w.WriteHeader(http.StatusNoContent)
	}))).Methods(http.MethodDelete)

	admin := in.PathPrefix("/admin").Subrouter()
	admin.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !g.isAdmin(user(r)) {
				http.NotFound(w, r)
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	admin.HandleFunc("/users", func(w http.ResponseWriter, _ *http.Request) {
		var names []string
		for _, u := range a.Store.Users() {
			names = append(names, u.Name)
		}
		write(w, names)
	}).Methods(http.MethodGet)
	return a
}

func headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(w, r)
	})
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
		w.Header().Set("Cache-Control", "no-store")
		c, err := r.Cookie("session")
		if err != nil {
			http.Error(w, "sign in first", http.StatusUnauthorized)
			return
		}
		u, ok := a.Store.SessionUser(c.Value)
		if !ok {
			http.Error(w, "sign in first", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userKey, u)))
	})
}

// note loads the note in the path. A foreign one looks like a missing one.
func (a *App) note(allowed func(store.User, store.Note) bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id, err := strconv.Atoi(mux.Vars(r)["id"])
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
	text := r.PostFormValue("text")
	if text == "" {
		http.Error(w, "text is required", http.StatusUnprocessableEntity)
		return
	}
	a.Store.EditNote(note(r).ID, text)
	w.WriteHeader(http.StatusNoContent)
}

func (a *App) login(w http.ResponseWriter, r *http.Request) {
	u, ok := a.Store.SignIn(r.PostFormValue("name"), r.PostFormValue("password"))
	if !ok {
		http.Error(w, "wrong name or password", http.StatusUnauthorized)
		return
	}
	http.SetCookie(w, sessionCookie(a.Store.StartSession(u.ID), int(store.SessionLife.Seconds())))
	write(w, map[string]string{"name": u.Name})
}

func (a *App) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("session"); err == nil {
		a.Store.EndSession(c.Value)
	}
	http.SetCookie(w, sessionCookie("", -1))
	w.WriteHeader(http.StatusNoContent)
}

func sessionCookie(value string, age int) *http.Cookie {
	return &http.Cookie{Name: "session", Value: value, Path: "/", MaxAge: age, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
}

func write(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
