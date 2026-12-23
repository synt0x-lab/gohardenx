// Package app is a small JSON service with go-restful, in the usual way: one WebService for
// each part, with filters for the login and for administrators.
package app

import (
	"net/http"
	"strconv"

	"github.com/emicklei/go-restful/v3"

	"github.com/synt0x-lab/gohardenx/examples/internal/store"
)

// App is the application. Serve Handler, not the Container, which does not have the
// defence against requests from other sites.
type App struct {
	Store     *store.Store
	Container *restful.Container
	Handler   http.Handler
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
	c := restful.NewContainer()
	a := &App{Store: store.New(), Container: c}
	a.Handler = g.sameOrigin(http.MaxBytesHandler(c, 64<<10))
	c.Filter(func(r *restful.Request, w *restful.Response, chain *restful.FilterChain) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		chain.ProcessFilter(r, w)
	})

	service := func(path string) *restful.WebService {
		return new(restful.WebService).Path(path).Consumes(restful.MIME_JSON).Produces(restful.MIME_JSON)
	}
	root := service("/")
	root.Route(root.POST("/login").To(a.login))
	root.Route(root.POST("/logout").AllowedMethodsWithoutContentType([]string{http.MethodPost}).Filter(a.signedIn).To(a.logout))
	root.Route(root.GET("/account").Filter(a.signedIn).To(func(r *restful.Request, w *restful.Response) {
		_ = w.WriteAsJson(map[string]string{"email": user(r).Email})
	}))
	c.Add(root)

	notes := service("/notes").Filter(a.signedIn)
	notes.Route(notes.GET("").To(func(r *restful.Request, w *restful.Response) {
		own := []store.Note{}
		for _, n := range a.Store.Notes() {
			if g.mayWrite(user(r), n) {
				own = append(own, n)
			}
		}
		_ = w.WriteAsJson(own)
	}))
	notes.Route(notes.GET("/{id:[0-9]+}").To(func(r *restful.Request, w *restful.Response) {
		id, _ := strconv.Atoi(r.PathParameter("id"))
		if n, ok := a.note(r, w, id, g.mayRead); ok {
			_ = w.WriteAsJson(n)
		}
	}))
	notes.Route(notes.DELETE("/{id:[0-9]+}").To(func(r *restful.Request, w *restful.Response) {
		id, _ := strconv.Atoi(r.PathParameter("id"))
		if n, ok := a.note(r, w, id, g.mayWrite); ok {
			a.Store.DeleteNote(n.ID)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	// The number of the note is in the body here.
	notes.Route(notes.POST("/edit").To(func(r *restful.Request, w *restful.Response) {
		var in struct {
			ID   int
			Text string
		}
		if r.ReadEntity(&in) != nil || in.Text == "" {
			_ = w.WriteErrorString(http.StatusUnprocessableEntity, "id and text are required")
			return
		}
		if n, ok := a.note(r, w, in.ID, g.mayWrite); ok {
			a.Store.EditNote(n.ID, in.Text)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	c.Add(notes)

	admin := service("/admin").Filter(a.signedIn).Filter(func(r *restful.Request, w *restful.Response, chain *restful.FilterChain) {
		if !g.isAdmin(user(r)) {
			_ = w.WriteErrorString(http.StatusNotFound, "not found")
			return
		}
		chain.ProcessFilter(r, w)
	})
	admin.Route(admin.GET("/users").To(func(_ *restful.Request, w *restful.Response) {
		var names []string
		for _, u := range a.Store.Users() {
			names = append(names, u.Name)
		}
		_ = w.WriteAsJson(names)
	}))
	c.Add(admin)
	return a
}

func user(r *restful.Request) store.User { u, _ := r.Attribute("user").(store.User); return u }

func (a *App) signedIn(r *restful.Request, w *restful.Response, chain *restful.FilterChain) {
	w.Header().Set("Cache-Control", "no-store")
	if c, err := r.Request.Cookie("session"); err == nil {
		if u, ok := a.Store.SessionUser(c.Value); ok {
			r.SetAttribute("user", u)
			chain.ProcessFilter(r, w)
			return
		}
	}
	_ = w.WriteErrorString(http.StatusUnauthorized, "sign in first")
}

// note loads a note, or answers itself. A foreign one looks like a missing one.
func (a *App) note(r *restful.Request, w *restful.Response, id int, allowed func(store.User, store.Note) bool) (store.Note, bool) {
	n, ok := a.Store.Note(id)
	if !ok || !allowed(user(r), n) {
		_ = w.WriteErrorString(http.StatusNotFound, "not found")
		return store.Note{}, false
	}
	return n, true
}

func (a *App) login(r *restful.Request, w *restful.Response) {
	var in struct{ Name, Password string }
	if r.ReadEntity(&in) != nil {
		_ = w.WriteErrorString(http.StatusUnprocessableEntity, "name and password are required")
		return
	}
	u, ok := a.Store.SignIn(in.Name, in.Password)
	if !ok {
		_ = w.WriteErrorString(http.StatusUnauthorized, "wrong name or password")
		return
	}
	http.SetCookie(w, sessionCookie(a.Store.StartSession(u.ID), int(store.SessionLife.Seconds())))
	_ = w.WriteAsJson(map[string]string{"name": u.Name})
}

func (a *App) logout(r *restful.Request, w *restful.Response) {
	if c, err := r.Request.Cookie("session"); err == nil {
		a.Store.EndSession(c.Value)
	}
	http.SetCookie(w, sessionCookie("", -1))
	_ = w.WriteAsJson("signed out")
}

func sessionCookie(value string, age int) *http.Cookie {
	return &http.Cookie{Name: "session", Value: value, Path: "/", MaxAge: age, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
}
