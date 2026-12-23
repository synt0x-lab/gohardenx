// Package app is a small JSON service with Echo, in the usual way: groups with
// middleware for the login and for administrators, and errors as return values.
package app

import (
	"net/http"
	"strconv"

	"github.com/labstack/echo/v5"
	"github.com/labstack/echo/v5/middleware"

	"github.com/synt0x-lab/gohardenx/examples/internal/store"
)

// App is the application.
type App struct {
	Store *store.Store
	Echo  *echo.Echo
}

// guards are the decisions that keep people out. Only tests replace them.
type guards struct {
	mayRead, mayWrite func(store.User, store.Note) bool
	isAdmin           func(store.User) bool
	sameOrigin        echo.MiddlewareFunc
}

func defaultGuards() guards {
	return guards{
		mayRead:    func(u store.User, n store.Note) bool { return n.Owner == u.ID || u.Role == "admin" },
		mayWrite:   func(u store.User, n store.Note) bool { return n.Owner == u.ID },
		isAdmin:    func(u store.User) bool { return u.Role == "admin" },
		sameOrigin: middleware.CSRF(),
	}
}

// New returns the application.
func New() *App { return build(defaultGuards()) }

func build(g guards) *App {
	a := &App{Store: store.New(), Echo: echo.New()}
	e := a.Echo
	e.Use(middleware.Recover(), headers, g.sameOrigin, middleware.BodyLimit(64<<10))
	e.POST("/login", a.login)

	in := e.Group("", a.signedIn)
	in.POST("/logout", a.logout)
	in.GET("/account", func(c *echo.Context) error {
		return c.JSON(http.StatusOK, map[string]string{"email": user(c).Email})
	})
	in.GET("/notes", func(c *echo.Context) error {
		own := []store.Note{}
		for _, n := range a.Store.Notes() {
			if g.mayWrite(user(c), n) {
				own = append(own, n)
			}
		}
		return c.JSON(http.StatusOK, own)
	})
	in.GET("/notes/:id", func(c *echo.Context) error { return c.JSON(http.StatusOK, note(c)) }, a.note(g.mayRead))
	in.POST("/notes/:id", a.edit, a.note(g.mayWrite))
	in.DELETE("/notes/:id", func(c *echo.Context) error {
		a.Store.DeleteNote(note(c).ID)
		return c.NoContent(http.StatusNoContent)
	}, a.note(g.mayWrite))

	admin := in.Group("/admin")
	admin.Use(func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c *echo.Context) error {
			if !g.isAdmin(user(c)) {
				return echo.ErrNotFound
			}
			return next(c)
		}
	})
	admin.GET("/users", func(c *echo.Context) error {
		var names []string
		for _, u := range a.Store.Users() {
			names = append(names, u.Name)
		}
		return c.JSON(http.StatusOK, names)
	})
	return a
}

func headers(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c *echo.Context) error {
		c.Response().Header().Set("X-Content-Type-Options", "nosniff")
		return next(c)
	}
}

func user(c *echo.Context) store.User { u, _ := c.Get("user").(store.User); return u }
func note(c *echo.Context) store.Note { n, _ := c.Get("note").(store.Note); return n }

func (a *App) signedIn(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c *echo.Context) error {
		c.Response().Header().Set("Cache-Control", "no-store")
		cookie, err := c.Cookie("session")
		if err != nil {
			return echo.ErrUnauthorized
		}
		u, ok := a.Store.SessionUser(cookie.Value)
		if !ok {
			return echo.ErrUnauthorized
		}
		c.Set("user", u)
		return next(c)
	}
}

// note loads the note in the path. A foreign one looks like a missing one.
func (a *App) note(allowed func(store.User, store.Note) bool) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c *echo.Context) error {
			id, err := strconv.Atoi(c.Param("id"))
			n, ok := a.Store.Note(id)
			if err != nil || !ok || !allowed(user(c), n) {
				return echo.ErrNotFound
			}
			c.Set("note", n)
			return next(c)
		}
	}
}

func (a *App) edit(c *echo.Context) error {
	text := c.FormValue("text")
	if text == "" {
		return echo.NewHTTPError(http.StatusUnprocessableEntity, "text is required")
	}
	a.Store.EditNote(note(c).ID, text)
	return c.NoContent(http.StatusNoContent)
}

func (a *App) login(c *echo.Context) error {
	u, ok := a.Store.SignIn(c.FormValue("name"), c.FormValue("password"))
	if !ok {
		return echo.NewHTTPError(http.StatusUnauthorized, "wrong name or password")
	}
	c.SetCookie(sessionCookie(a.Store.StartSession(u.ID), int(store.SessionLife.Seconds())))
	return c.JSON(http.StatusOK, map[string]string{"name": u.Name})
}

func (a *App) logout(c *echo.Context) error {
	if cookie, err := c.Cookie("session"); err == nil {
		a.Store.EndSession(cookie.Value)
	}
	c.SetCookie(sessionCookie("", -1))
	return c.NoContent(http.StatusNoContent)
}

func sessionCookie(value string, age int) *http.Cookie {
	return &http.Cookie{Name: "session", Value: value, Path: "/", MaxAge: age, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
}
