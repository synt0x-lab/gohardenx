// Package app is a small JSON service with Huma on a chi router, in the usual way: typed
// operations, and middleware for the login. The list of routes comes from chi, so it also has
// the operations that are hidden in the OpenAPI document.
package app

import (
	"context"
	"net/http"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humachi"
	"github.com/go-chi/chi/v5"

	"github.com/synt0x-lab/gohardenx/examples/internal/store"
)

// App is the application.
type App struct {
	Store  *store.Store
	Router *chi.Mux
	API    huma.API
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
	a := &App{Store: store.New(), Router: chi.NewRouter()}
	a.Router.Use(headers, g.sameOrigin)
	a.API = humachi.New(a.Router, huma.DefaultConfig("Notes", "1"))

	huma.Register(a.API, huma.Operation{OperationID: "login", Method: http.MethodPost, Path: "/login"}, a.login)
	in := huma.NewGroup(a.API)
	in.UseMiddleware(a.signedIn)
	huma.Register(in, huma.Operation{OperationID: "logout", Method: http.MethodPost, Path: "/logout"}, a.logout)
	huma.Register(in, huma.Operation{OperationID: "account", Method: http.MethodGet, Path: "/account"},
		func(ctx context.Context, _ *struct{}) (*answer[account], error) {
			return &answer[account]{account{user(ctx).Email}}, nil
		})
	huma.Register(in, huma.Operation{OperationID: "list", Method: http.MethodGet, Path: "/notes"},
		func(ctx context.Context, _ *struct{}) (*answer[[]store.Note], error) {
			own := []store.Note{}
			for _, n := range a.Store.Notes() {
				if g.mayWrite(user(ctx), n) {
					own = append(own, n)
				}
			}
			return &answer[[]store.Note]{own}, nil
		})
	huma.Register(in, huma.Operation{OperationID: "read", Method: http.MethodGet, Path: "/notes/{id}"},
		func(ctx context.Context, input *noteID) (*answer[store.Note], error) {
			n, err := a.note(ctx, input.ID, g.mayRead)
			return &answer[store.Note]{n}, err
		})
	huma.Register(in, huma.Operation{OperationID: "delete", Method: http.MethodDelete, Path: "/notes/{id}"},
		func(ctx context.Context, input *noteID) (*struct{}, error) {
			n, err := a.note(ctx, input.ID, g.mayWrite)
			if err == nil {
				a.Store.DeleteNote(n.ID)
			}
			return nil, err
		})
	// The number of the note is in the body here.
	huma.Register(in, huma.Operation{OperationID: "edit", Method: http.MethodPost, Path: "/edit", DefaultStatus: http.StatusNoContent},
		func(ctx context.Context, input *struct{ Body edit }) (*struct{}, error) {
			n, err := a.note(ctx, input.Body.ID, g.mayWrite)
			if err == nil {
				a.Store.EditNote(n.ID, input.Body.Text)
			}
			return nil, err
		})
	huma.Register(in, huma.Operation{OperationID: "users", Method: http.MethodGet, Path: "/admin/users", Hidden: true},
		func(ctx context.Context, _ *struct{}) (*answer[[]string], error) {
			if !g.isAdmin(user(ctx)) {
				return nil, huma.Error404NotFound("not found")
			}
			var names []string
			for _, u := range a.Store.Users() {
				names = append(names, u.Name)
			}
			return &answer[[]string]{names}, nil
		})
	return a
}

type answer[T any] struct{ Body T }

type account struct {
	Email string `json:"email"`
}

type noteID struct {
	ID int `path:"id"`
}

type edit struct {
	ID   int    `json:"id"`
	Text string `json:"text" minLength:"1"`
}

func headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(w, r)
	})
}

type key struct{}

func user(ctx context.Context) store.User { u, _ := ctx.Value(key{}).(store.User); return u }

func (a *App) signedIn(ctx huma.Context, next func(huma.Context)) {
	ctx.SetHeader("Cache-Control", "no-store")
	if c, err := huma.ReadCookie(ctx, "session"); err == nil {
		if u, ok := a.Store.SessionUser(c.Value); ok {
			next(huma.WithValue(ctx, key{}, u))
			return
		}
	}
	_ = huma.WriteErr(a.API, ctx, http.StatusUnauthorized, "sign in first")
}

// note loads a note. A foreign one looks like a missing one.
func (a *App) note(ctx context.Context, id int, allowed func(store.User, store.Note) bool) (store.Note, error) {
	n, ok := a.Store.Note(id)
	if !ok || !allowed(user(ctx), n) {
		return store.Note{}, huma.Error404NotFound("not found")
	}
	return n, nil
}

type withCookie struct {
	SetCookie http.Cookie `header:"Set-Cookie"`
}

func (a *App) login(_ context.Context, input *struct {
	Body struct {
		Name     string `json:"name"`
		Password string `json:"password"`
	}
}) (*withCookie, error) {
	u, ok := a.Store.SignIn(input.Body.Name, input.Body.Password)
	if !ok {
		return nil, huma.Error401Unauthorized("wrong name or password")
	}
	return &withCookie{sessionCookie(a.Store.StartSession(u.ID), int(store.SessionLife.Seconds()))}, nil
}

type signedOut struct {
	SetCookie http.Cookie `header:"Set-Cookie"`
	Body      string
}

func (a *App) logout(_ context.Context, input *struct {
	Session string `cookie:"session"`
}) (*signedOut, error) {
	a.Store.EndSession(input.Session)
	return &signedOut{sessionCookie("", -1), "signed out"}, nil
}

func sessionCookie(value string, age int) http.Cookie {
	return http.Cookie{Name: "session", Value: value, Path: "/", MaxAge: age, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
}
