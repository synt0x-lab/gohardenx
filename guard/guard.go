// Package guard puts defences around an application. The attacks of package attack show whether they do
// their work. There are two ways in, with the same [Basics]:
//
//   - [WithoutRules] has headers, no-store, a check against requests from other sites, and a limit for
//     bodies. It works with every http.Handler, also with a router of chi, Gin, Echo and others.
//   - [WithRules] has all of that, and checks for each request whether the rule of the route allows it. It
//     needs a route.Mux.
//
// Serve the handler that they return, and give the same one to the test. A server that starts the router
// inside, as Run of Gin and Start of Echo do, has none of these defences, and no test notices it.
//
// These are not protected:
//
//   - Permissions, with WithoutRules. Nothing there checks who may open a page or change an object. That
//     stays the task of your application. WithRules says what it leaves to the handler.
//   - WebSockets. A connection begins with a GET request, and those pass from every site. Check the
//     Origin header in your application.
//   - Old browsers. If a browser sends neither Sec-Fetch-Site nor Origin, a request from another site
//     looks like one that does not come from a browser, and passes. Firefox before version 70 is
//     one. The SameSite flag of [Cookie] is the second layer.
//   - Time. A client that sends or reads slowly keeps a connection busy. Set the time limits of
//     http.Server, at least ReadHeaderTimeout.
//
// The package reads no environment variable, and a defence can only be switched off in the code, with
// a reason. See [Off].
package guard

import (
	"math"
	"net/http"
	"time"

	"github.com/synt0x-lab/gohardenx/internal/seam"
)

// WithoutRules puts the ready defences around any handler: headers, no-store, the check against
// requests from other sites, and a limit for bodies. It does not check who may open a page: that stays
// the task of your application.
//
// The headers are there before h runs, so h can replace one of them for its answer with
// w.Header().Set, for example with a Content-Security-Policy of its own, or a Cache-Control for images
// that everybody may see. It can also remove one, and nothing here notices that. The attacks do.
//
// Some handlers add their headers and do not replace these, such as httputil.ReverseProxy and the
// adaptor of Fiber. Then the answer has both. Browsers follow both policies, and no-store stays valid,
// so whatever that handler wants to allow has no effect. Give Basics.CSP the policy that its pages need,
// or switch "headers" or "cache" off with [Off], on the route or everywhere.
//
// Requests from other sites are refused with 403 if they use a method other than GET, HEAD and
// OPTIONS, so a GET must not change anything. Another subdomain, port or scheme of your own site counts
// as another site: a page on app.example.com cannot send a form to api.example.com. Only for a browser
// that does not send Sec-Fetch-Site, another scheme alone makes no difference. If a proxy is in front,
// it must keep the Host header.
//
// A body that is larger than the limit is refused with 413, before h runs. If the client does not say
// how long the body is, h runs, and gets an *http.MaxBytesError while it reads. So look at the error of
// r.ParseForm: r.PostFormValue hides it, and returns an empty text.
//
// If anything in b is wrong, WithoutRules returns no handler, and one error with all mistakes.
func WithoutRules(h http.Handler, b Basics) (http.Handler, error) {
	g, wrong := b.build(nil)
	if h == nil {
		wrong = append([]string{"there is no handler"}, wrong...)
	}
	if len(wrong) > 0 {
		return nil, startError(wrong)
	}
	g.next = h
	return g, nil
}

// Basics changes the ready defences. The zero value is what most applications need.
type Basics struct {
	// CSP replaces the default Content-Security-Policy. That one allows only files from the same site,
	// and no scripts or styles inside a page:
	//
	//	default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'
	//
	// Pages that need such scripts, or files from other sites, do not work with it: set a policy that
	// allows what they need.
	CSP string

	// HSTS tells browsers for how long they may open this host only with HTTPS. 0 does not send it. Set
	// it only for a host that has HTTPS and keeps it: until the time is over, nobody can go back. No
	// attack checks it.
	HSTS time.Duration

	// MaxBody is the largest body of a request in bytes. 0 stands for 1 MiB. A compressed body counts as
	// it was sent, and not as large as it becomes.
	MaxBody int64

	// MaxBodyOn has other limits for single routes, such as "POST /projects/{id}/upload". A
	// placeholder stands for one part of the address. "{path...}" and an address that ends with a slash
	// are not possible. The limit is also valid for a more exact route of your application that fits,
	// such as "POST /projects/new/upload".
	//
	// If your router also accepts another form of the address, such as /Login or /login/ for /login,
	// MaxBody is valid there. That matters for a limit that is smaller than MaxBody.
	//
	// With WithRules, these are routes from Rules, of every form, and nothing else fits.
	MaxBodyOn map[string]int64

	// Refuse writes the answer to a request that a defence refuses: 403 or 413, and for WithRules also
	// 401, 404, 405 or 500. By default that is a short text. It must write the status: without that, the
	// client gets 200, although your handler did not run. It does not get the reason, which is in
	// Config.Log. For an address that no route has, http.ServeMux writes the answer.
	Refuse func(w http.ResponseWriter, r *http.Request, status int)

	// Off switches defences off, each with a reason.
	Off []Off
}

// Off switches one defence off, on one route or everywhere. The report of attack.Run lists it, also if
// the test is green, but only with attack.Handler: over a network, as with attack.Loopback, it does not
// know about it.
type Off struct {
	// Defence is "headers", "cache", "csrf" or "body". "cache" is the header Cache-Control: no-store, and
	// "headers" are all others.
	//
	// For WithRules, there are two more, only with a Route, for what is not in the address. "owner" leaves
	// the check of the owner to the handler: guard still checks the login and the roles. "link" leaves the
	// whole rule to the handler, also its other parts, such as an owner who needs no code. Then everybody
	// reaches the handler.
	Defence string

	// Route is a method and the exact address, such as "POST /webhooks/stripe". Placeholders are not
	// possible: they would also open a more exact route of your application. Nothing else fits, also not
	// the same address with other letters or an encoded slash. Empty stands for every route.
	//
	// With WithRules, it is a route from Rules, such as "POST /webhooks/{name}", and only that one.
	Route string

	// Reason says why this is safe. It must not be empty.
	Reason string
}

// Cookie returns a session cookie with Secure, HttpOnly, SameSite=Lax and the path "/". If the name
// begins with "__Host-", such as "__Host-session", browsers refuse a cookie without Secure, with another
// path or with a Domain. They do not ask for HttpOnly and SameSite.
//
// If life is 0, the cookie ends with the browser. If it is negative, the browser deletes the cookie.
// The server must end a session by itself as well: a client can send a cookie for as long as it wants.
//
// Safari may not store such a cookie without HTTPS, not even from localhost.
func Cookie(name, value string, life time.Duration) *http.Cookie {
	return &http.Cookie{
		Name: name, Value: value, MaxAge: maxAge(life),
		Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	}
}

func maxAge(life time.Duration) int {
	switch {
	case life < 0:
		return -1
	case life == 0:
		return 0
	case life < time.Second:
		return 1 // 0 would mean no limit
	}
	return int(min(life/time.Second, math.MaxInt32)) // an int can have 32 bits
}

// The names of the defences, for Off and for attack.Without.
const (
	headers = "headers"
	cache   = "cache"
	csrf    = "csrf"
	body    = "body"
)

const (
	defaultPolicy  = "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'"
	defaultMaxBody = 1 << 20
)

// handler does not change after it was built.
type handler struct {
	next    http.Handler   // nil with rules
	routes  *http.ServeMux // with rules: each handler is a *guarded
	policy  string
	hsts    string // empty if it is not sent
	sites   *http.CrossOriginProtection
	maxBody int64
	limits  *http.ServeMux // other limits, each as a handler of type limit
	refuse  func(http.ResponseWriter, *http.Request, int)

	offEverywhere map[string]bool
	offOn         map[place]bool
	about         *seam.Guard // for the test

	restores bool            // with rules: a route has no headers or no-store
	asksFor  map[string]bool // with rules: the parts of a rule that some route needs

	taken map[string]func() // by a test, see without
}

// place is one defence on one route.
type place struct{ defence, method, address string }

func (g *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if g.routes != nil {
		g.serveRoutes(w, r)
		return
	}
	seam.Meet(r, g.about)
	off := func(defence string) bool { return g.offOn[place{defence, r.Method, r.URL.EscapedPath()}] }
	if g.uses(headers, off(headers)) {
		g.setHeaders(w.Header())
	}
	if g.uses(cache, off(cache)) {
		w.Header().Set("Cache-Control", "no-store")
	}
	if g.passes(w, r, off(csrf), off(body), g.limit) {
		g.next.ServeHTTP(w, r)
	}
}

func (g *handler) setHeaders(h http.Header) {
	h.Set("Content-Security-Policy", g.policy)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY") // for an answer whose own policy says nothing about frames
	// With "no-referrer", a browser can send "Origin: null" from a form of the same site.
	h.Set("Referrer-Policy", "same-origin")
	if g.hsts != "" {
		h.Set("Strict-Transport-Security", g.hsts)
	}
}

// passes checks where the request comes from and how large it is. If it returns false, it has written
// the answer.
func (g *handler) passes(w http.ResponseWriter, r *http.Request, anySite, anySize bool, limit func(*http.Request) int64) bool {
	if g.uses(csrf, anySite) && g.sites.Check(r) != nil {
		g.refuse(w, r, http.StatusForbidden)
		return false
	}
	if g.uses(body, anySize) {
		most := limit(r)
		if r.ContentLength > most {
			g.refuse(w, r, http.StatusRequestEntityTooLarge)
			return false
		}
		if r.Body != nil && r.Body != http.NoBody {
			// Not in a copy of the request: a log around this handler reads r.Pattern afterwards.
			r.Body = http.MaxBytesReader(w, r.Body, most)
		}
	}
	return true
}

// uses reports whether a defence looks at a request, if it is not off on its route.
func (g *handler) uses(defence string, off bool) bool {
	if off || g.offEverywhere[defence] {
		return false
	}
	if ran := g.taken[defence]; ran != nil {
		ran()
		return false
	}
	return true
}

// limit is the largest body for a request. As a handler, it only takes a place in a ServeMux.
type limit int64

func (limit) ServeHTTP(http.ResponseWriter, *http.Request) {}

func (g *handler) limit(r *http.Request) int64 {
	if g.limits != nil {
		// For an address that ServeMux would clean first, this is a redirect, and not a limit.
		if h, _ := g.limits.Handler(r); h != nil {
			if most, ok := h.(limit); ok {
				return int64(most)
			}
		}
	}
	return g.maxBody
}

func refuse(w http.ResponseWriter, _ *http.Request, status int) {
	http.Error(w, http.StatusText(status), status)
}
