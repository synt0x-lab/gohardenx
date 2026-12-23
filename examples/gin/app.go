// Package app is a small JSON service with Gin, in the usual way: groups with
// middleware for the login, for the owner of a note and for administrators.
package app

import (
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"

	"github.com/synt0x-lab/gohardenx/examples/internal/store"
)

// App is the application.
type App struct {
	Store  *store.Store
	Engine *gin.Engine
}

// guards are the decisions that keep people out. Only tests replace them.
type guards struct {
	mayRead, mayWrite func(store.User, store.Note) bool
	isAdmin           func(store.User) bool
	sameOrigin        func(*http.Request) error
}

func defaultGuards() guards {
	return guards{
		mayRead:    func(u store.User, n store.Note) bool { return n.Owner == u.ID || u.Role == "admin" },
		mayWrite:   func(u store.User, n store.Note) bool { return n.Owner == u.ID },
		isAdmin:    func(u store.User) bool { return u.Role == "admin" },
		sameOrigin: http.NewCrossOriginProtection().Check,
	}
}

// New returns the application.
func New() *App { return build(defaultGuards()) }

func build(g guards) *App {
	a := &App{Store: store.New(), Engine: gin.New()}
	e := a.Engine
	e.Use(gin.Recovery(), headers, func(c *gin.Context) {
		if g.sameOrigin(c.Request) != nil {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "request from another site"})
		}
	})
	e.NoRoute(notFound)
	e.POST("/login", a.login)

	in := e.Group("/", a.signedIn)
	in.POST("/logout", a.logout)
	in.GET("/account", func(c *gin.Context) { c.JSON(http.StatusOK, gin.H{"email": user(c).Email}) })
	in.GET("/notes", func(c *gin.Context) {
		own := []store.Note{}
		for _, n := range a.Store.Notes() {
			if g.mayWrite(user(c), n) {
				own = append(own, n)
			}
		}
		c.JSON(http.StatusOK, own)
	})
	in.GET("/notes/:id", a.note(g.mayRead), func(c *gin.Context) { c.JSON(http.StatusOK, note(c)) })
	in.POST("/notes/:id", a.note(g.mayWrite), a.edit)
	in.DELETE("/notes/:id", a.note(g.mayWrite), func(c *gin.Context) {
		a.Store.DeleteNote(note(c).ID)
		c.Status(http.StatusNoContent)
	})
	in.GET("/export/note-:id", a.note(g.mayRead), func(c *gin.Context) { c.String(http.StatusOK, "%s", note(c).Text) })

	admin := in.Group("/admin", func(c *gin.Context) {
		if !g.isAdmin(user(c)) {
			notFound(c)
		}
	})
	admin.GET("/users", func(c *gin.Context) {
		var names []string
		for _, u := range a.Store.Users() {
			names = append(names, u.Name)
		}
		c.JSON(http.StatusOK, names)
	})
	return a
}

func headers(c *gin.Context) { c.Header("X-Content-Type-Options", "nosniff") }

func notFound(c *gin.Context) {
	c.AbortWithStatusJSON(http.StatusNotFound, gin.H{"error": "not found"})
}

func user(c *gin.Context) store.User { return c.MustGet("user").(store.User) }
func note(c *gin.Context) store.Note { return c.MustGet("note").(store.Note) }

func (a *App) signedIn(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	token, _ := c.Cookie("session")
	u, ok := a.Store.SessionUser(token)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "sign in first"})
		return
	}
	c.Set("user", u)
}

// note loads the note in the path. A foreign one looks like a missing one.
func (a *App) note(allowed func(store.User, store.Note) bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		id, err := strconv.Atoi(c.Param("id"))
		n, ok := a.Store.Note(id)
		if err != nil || !ok || !allowed(user(c), n) {
			notFound(c)
			return
		}
		c.Set("note", n)
	}
}

func (a *App) edit(c *gin.Context) {
	var form struct {
		Text string `form:"text" binding:"required"`
	}
	if c.ShouldBind(&form) != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": "text is required"})
		return
	}
	a.Store.EditNote(note(c).ID, form.Text)
	c.Status(http.StatusNoContent)
}

func (a *App) login(c *gin.Context) {
	u, ok := a.Store.SignIn(c.PostForm("name"), c.PostForm("password"))
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "wrong name or password"})
		return
	}
	setSession(c, a.Store.StartSession(u.ID), int(store.SessionLife.Seconds()))
	c.JSON(http.StatusOK, gin.H{"name": u.Name})
}

func (a *App) logout(c *gin.Context) {
	if token, err := c.Cookie("session"); err == nil {
		a.Store.EndSession(token)
	}
	setSession(c, "", -1)
	c.Status(http.StatusNoContent)
}

func setSession(c *gin.Context, value string, age int) {
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie("session", value, age, "/", "", true, true)
}
