// Package app is a small service with Fiber v3, in the usual way: groups with middleware for
// the login and for administrators, and Fiber's own middleware against requests from other
// sites.
//
// Fiber uses the memory of a request again for the next one. Text that is kept, such as that
// of a note, is copied first. Without that, a note would later hold a piece of another
// request.
package app

import (
	"html/template"
	"strconv"
	"strings"

	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/extractors"
	"github.com/gofiber/fiber/v3/middleware/csrf"
	"github.com/gofiber/fiber/v3/middleware/recover"

	"github.com/synt0x-lab/gohardenx/examples/internal/store"
)

// App is the application.
type App struct {
	Store *store.Store
	Fiber *fiber.App
}

// guards are the decisions that keep people out. Only tests replace them.
type guards struct {
	mayRead, mayWrite func(store.User, store.Note) bool
	isAdmin           func(store.User) bool
	csrf              csrf.Config
}

func defaultGuards() guards {
	return guards{
		mayRead:  func(u store.User, n store.Note) bool { return n.Owner == u.ID || u.Role == "admin" },
		mayWrite: func(u store.User, n store.Note) bool { return n.Owner == u.ID },
		isAdmin:  func(u store.User) bool { return u.Role == "admin" },
		csrf:     csrf.Config{CookieName: "__Host-csrf", CookiePath: "/", CookieSecure: true, CookieHTTPOnly: true, Extractor: extractors.FromForm("csrf")},
	}
}

// New returns the application.
func New() *App { return build(defaultGuards()) }

func build(g guards) *App {
	a := &App{Store: store.New(), Fiber: fiber.New(fiber.Config{BodyLimit: 64 << 10})}
	f := a.Fiber
	f.Use(recover.New(), func(c fiber.Ctx) error {
		c.Set("X-Content-Type-Options", "nosniff")
		c.Set("Content-Security-Policy", "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		c.Set("Referrer-Policy", "same-origin")
		c.Set("Cache-Control", "no-store")
		return c.Next()
	}, csrf.New(g.csrf))
	f.Get("/login", func(c fiber.Ctx) error { return page(c, "login", nil) })
	f.Post("/login", a.login)

	in := f.Group("/", a.signedIn)
	in.Post("/logout", a.logout)
	in.Get("/account", func(c fiber.Ctx) error { return page(c, "account", user(c).Email) })
	in.Get("/notes", func(c fiber.Ctx) error {
		own := []store.Note{}
		for _, n := range a.Store.Notes() {
			if g.mayWrite(user(c), n) {
				own = append(own, n)
			}
		}
		return c.JSON(own)
	})
	in.Get("/notes/:id<int>", a.note(g.mayRead), func(c fiber.Ctx) error { return c.JSON(note(c)) })
	in.Post("/notes/:id<int>", a.note(g.mayWrite), a.edit)
	in.Delete("/notes/:id<int>", a.note(g.mayWrite), func(c fiber.Ctx) error {
		a.Store.DeleteNote(note(c).ID)
		return c.SendStatus(fiber.StatusNoContent)
	})

	admin := fiber.New()
	admin.Use(func(c fiber.Ctx) error {
		if !g.isAdmin(user(c)) {
			return fiber.ErrNotFound
		}
		return c.Next()
	})
	admin.Get("/users", func(c fiber.Ctx) error {
		var names []string
		for _, u := range a.Store.Users() {
			names = append(names, u.Name)
		}
		return c.JSON(names)
	})
	in.Use("/admin", admin)
	return a
}

type key int

const (
	userKey key = iota
	noteKey
)

func user(c fiber.Ctx) store.User { return fiber.Locals[store.User](c, userKey) }
func note(c fiber.Ctx) store.Note { return fiber.Locals[store.Note](c, noteKey) }

func (a *App) signedIn(c fiber.Ctx) error {
	u, ok := a.Store.SessionUser(c.Cookies("session"))
	if !ok {
		return fiber.ErrUnauthorized
	}
	fiber.Locals(c, userKey, u)
	return c.Next()
}

// note loads the note in the path. A foreign one looks like a missing one.
func (a *App) note(allowed func(store.User, store.Note) bool) fiber.Handler {
	return func(c fiber.Ctx) error {
		id, err := strconv.Atoi(c.Params("id"))
		n, ok := a.Store.Note(id)
		if err != nil || !ok || !allowed(user(c), n) {
			return fiber.ErrNotFound
		}
		fiber.Locals(c, noteKey, n)
		return c.Next()
	}
}

func (a *App) edit(c fiber.Ctx) error {
	text := strings.Clone(c.FormValue("text")) // kept after the request
	if text == "" {
		return fiber.NewError(fiber.StatusUnprocessableEntity, "text is required")
	}
	a.Store.EditNote(note(c).ID, text)
	return c.SendStatus(fiber.StatusNoContent)
}

func (a *App) login(c fiber.Ctx) error {
	u, ok := a.Store.SignIn(c.FormValue("name"), c.FormValue("password"))
	if !ok {
		return fiber.NewError(fiber.StatusUnauthorized, "wrong name or password")
	}
	setSession(c, a.Store.StartSession(u.ID), int(store.SessionLife.Seconds()))
	return c.Redirect().To("/account")
}

func (a *App) logout(c fiber.Ctx) error {
	a.Store.EndSession(c.Cookies("session"))
	setSession(c, "", -1)
	return c.Redirect().To("/login")
}

func setSession(c fiber.Ctx, value string, age int) {
	c.Cookie(&fiber.Cookie{Name: "session", Value: value, Path: "/", MaxAge: age, Secure: true, HTTPOnly: true, SameSite: fiber.CookieSameSiteLaxMode})
}

var pages = template.Must(template.New("").Parse(`
{{define "login"}}<!doctype html><title>Sign in</title>
<form method="post" action="/login"><input type="hidden" name="csrf" value="{{.Token}}">
<input name="name"><input name="password" type="password"><button>Sign in</button></form>{{end}}
{{define "account"}}<!doctype html><title>Account</title><p>{{.Data}}</p>
<form method="post" action="/logout"><input type="hidden" name="csrf" value="{{.Token}}"><button>Sign out</button></form>{{end}}
`))

func page(c fiber.Ctx, name string, data any) error {
	c.Type("html", "utf-8")
	return pages.ExecuteTemplate(c, name, map[string]any{"Token": csrf.TokenFromContext(c), "Data": data})
}
