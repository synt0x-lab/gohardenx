package guard

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/internal/seam"
	"github.com/synt0x-lab/gohardenx/route"
)

// WithRules puts the same defences as [WithoutRules] around the routes of mux, and lets a request reach
// its handler only if the rule of the route allows it. Everything that is not clearly allowed is
// refused.
//
// Each route needs a rule, and each rule a route. If anything is missing or wrong, WithRules returns no
// handler, and one error with all mistakes.
//
// The mux belongs to WithRules from this call on, also if there is an error: whoever registers another
// route gets a panic, and the mux itself answers every request with 500. So no route stays open by
// mistake. Serve the handler that WithRules returns. A mux cannot be given to it twice.
//
// A refused request gets one of these answers, see also [Basics.Refuse]:
//
//   - 401: nobody is signed in, and the page needs it.
//   - 403: the user has none of the roles. A request from another site gets it too.
//   - 404: the object belongs to somebody else or does not exist, which looks the same, or the rule is
//     access.Nobody. RevealsExistence in a rule changes nothing here.
//   - 405: the route serves every method, and no rule is about this one. GET also stands for HEAD.
//   - 413: the body is too large.
//   - 421: Basics.Hosts does not have the host of the request.
//   - 500: User or Owns returned an error, or User returned a role that is not in Config, or roles
//     without an ID.
//
// The rules look at the route and at the address, and these stay the task of the handler:
//
//   - Whether the object exists. A role is enough to get in with any ID, and an object can be deleted
//     after the check.
//   - What a list shows. Nothing here removes the objects of others from it.
//   - An ID in the body or in the query. Such a route does not start without an [Off] for "owner".
//   - A change between the check and the write. Name the owner in the query that writes, too.
//   - Routes of another router inside a handler. For "/api/", one rule stands for everything below. A mux
//     that is registered directly is an error, but behind http.StripPrefix nobody sees it.
//
// WithRules does what the rules say, also if a rule is wrong. If the test reads the same rules, its
// attacks do not notice that either: with access.SignedIn in place of access.Owner, everybody who is
// signed in gets every object, and no attack fails. So attack.Run needs Spec.Snapshot here. Then a
// change of the rules shows in a file that you commit. A rule that was wrong from the start shows
// nowhere, so read the list. With attack.Loopback, the test does not notice the guard, and does not ask
// for a Snapshot: set it yourself.
func WithRules(mux *route.Mux, c Config) (http.Handler, error) {
	var wrong []string
	if mux == nil {
		wrong = append(wrong, "there is no mux")
	}
	var routes []seam.Route
	if mux != nil {
		var ok bool
		if routes, ok = seam.Take(mux); !ok {
			return nil, startError([]string{"the mux was given to WithRules before"})
		}
		if len(routes) == 0 {
			wrong = append(wrong, "the mux has no routes")
		}
	}
	add := func(format string, args ...any) { wrong = append(wrong, fmt.Sprintf(format, args...)) }
	t := newTable(routes, c.Rules, add)
	g, more := c.Basics.build(t)
	g.log = c.Log
	g.about.Rules, g.asksFor = map[string]access.Rule{}, map[string]bool{}
	for _, one := range t.sorted() {
		off := func(defence string) bool { return g.offOn[place{defence, one.pattern.method, one.pattern.address}] }
		one.compile(c, off("owner"), off("link"), add)
		one.offHeaders, one.offCache, one.offCSRF, one.offBody = off(headers), off(cache), off(csrf), off(body)
		one.offHost = g.offLikeGet(host, one.pattern.method, one.pattern.address)
		one.times = times{none: g.offLikeGet(timing, one.pattern.method, one.pattern.address), limit: time.Duration(one.time)}
		if get := t.gate(http.MethodGet, one.pattern.address); one.time == 0 && one.pattern.method == http.MethodHead && get != nil {
			one.times.limit = time.Duration(get.time) // for a route with a rule of its own for HEAD
		}
		if one.most == 0 {
			one.most = g.maxBody
		}
		g.restores = g.restores || one.offHeaders || one.offCache
		// ServeMux compares the host letter by letter, and an IPv6 address has no brackets there.
		if name, _, _ := strings.Cut(one.pattern.address, "/"); name != "" && g.hosts != nil && !one.offHost && !g.hosts[name] && !g.hosts["["+name+"]"] {
			add("%s: Hosts does not have the host of this route, so nobody could open it", one.pattern)
		}
		one.asksFor(g.asksFor)
		g.about.Rules[one.pattern.String()] = clone(one.rule)
	}
	slices.Sort(wrong) // by route
	c.wrong(t, len(wrong) > 0, add)
	if wrong = append(wrong, more...); len(wrong) > 0 {
		return nil, startError(wrong)
	}

	ask := &asked{user: c.User, roles: slices.Concat(c.Roles, c.Limited), log: c.Log}
	g.routes = http.NewServeMux()
	for _, e := range t.entries {
		e.asked = ask
		g.routes.Handle(e.pattern, e)
	}
	return g, nil
}

// Config says who may use which route, and how guard finds out who sent a request.
type Config struct {
	Basics Basics

	// Rules has a rule for each route and method. If the test reads the same rules, its attacks cannot
	// notice a wrong one, see WithRules.
	Rules access.Rules

	// User says who sent the request. The zero User is a visitor. It is called once for a request, and
	// not at all if the rule is access.Public, access.Nobody, or an access.Link and nothing else.
	//
	// A login that is not complete, for example before the second factor, must have a role from Limited,
	// or be a visitor. If it has no role, access.SignedIn lets it in.
	//
	// An error refuses the request. It goes to Log as it is, so it must not hold a secret.
	User func(*http.Request) (User, error)

	// Owns has a function for each kind of object that a rule with access.Owner needs.
	Owns Owns

	// Roles are the roles of complete logins. Limited are the others, such as "read token" or "before the
	// second factor". A user with any other role gets no further. If there is a limited role, a rule
	// must name the roles, and access.SignedIn is an error.
	Roles, Limited []string

	// Log gets the errors of User and Owns, with the route, and the hosts that Basics.Hosts refuses. It
	// is slog.Default if nil.
	Log *slog.Logger
}

// Owns says who owns an object. The key is the kind of object: the name in access.Owner, or the one that a
// rule gives a placeholder with Param. Each kind that a rule needs must have a function.
//
//	Owns: guard.Owns{"note": a.ownsNote}
//
// A function gets the user who is signed in, and says whether the object in the address is theirs.
//
// params has the values from the address: {"id": "7"} for /notes/7 and the route "GET /notes/{id}". The names
// are those of the placeholders, or the keys that the rule gives them with Param. If the address has more than
// one value for one object, such as {project} and {id}, the function must check all of them. A value can be any
// text that somebody writes into the address, but it is never empty: such a request is refused before.
//
// If an address names objects of several kinds, guard asks for each of them, and all must belong to the
// user. Whether they belong together is the task of the handler.
//
//   - true: it belongs to the user. guard still asks for the other kinds.
//   - false: it belongs to somebody else, or there is no such object. The answer is 404, the same for both, and
//     nothing goes to Log.
//   - An error: nobody knows. The request is refused with 500, also together with true. The error goes to
//     Log as it is, so it must not hold a secret.
//
// guard does not call a function if the rule lets the user in without it, for example because of a role.
// ctx is the context of the request.
type Owns map[string]func(ctx context.Context, u User, params map[string]string) (bool, error)

// User is who sent a request.
type User struct {
	ID    string // empty for a visitor
	Roles []string
}

type userKey struct{}

// UserOf returns the user that [WithRules] has checked. It is the zero User for a visitor, where the
// User of [Config] was not called, such as on a route with access.Public, and for a request that did
// not pass through WithRules.
func UserOf(r *http.Request) User {
	u, _ := r.Context().Value(userKey{}).(User)
	return u
}

// guarded is a route with its handler. What ServeMux has found is what is checked, and what runs.
type guarded struct {
	pattern string
	next    http.Handler
	gates   map[string]*gate // by method
	allow   string           // the methods
	asked   *asked
}

// asked is what finds out who sent a request.
type asked struct {
	user  func(*http.Request) (User, error)
	roles []string // all that a user may have
	log   *slog.Logger
}

// gate is the rule for one route and one method.
type gate struct {
	pattern pattern
	rule    access.Rule // only at the start

	nobody   bool
	anyone   bool // nobody is asked for
	handler  bool // everybody gets in, and the handler decides
	signedIn bool
	roles    []string
	owners   [][]string // one list of roles for each Owner; nil is every role
	kinds    []kind     // empty if the handler checks the owner

	offHeaders, offCache, offHost, offCSRF, offBody bool
	most                                            int64
	time                                            int64 // 0 if TimeOn has none
	times                                           times
}

// kind is one object in the address.
type kind struct {
	name string
	owns owns
	keys map[string]string // the placeholders, by the name in the rule
}

// carrier brings the guard and the headers from before to the route. Only ServeMux writes to it. The
// handler gets the original writer.
type carrier struct {
	http.ResponseWriter
	guard  *handler
	before http.Header // nil if no route needs it
}

var ourHeaders = []string{"Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Strict-Transport-Security"}

const cacheHeader = "Cache-Control"

func (g *handler) serveRoutes(w http.ResponseWriter, r *http.Request) {
	seam.Meet(r, g.about)
	c := carrier{ResponseWriter: w, guard: g}
	h := w.Header()
	if g.restores {
		c.before = http.Header{}
		for _, name := range append([]string{cacheHeader}, ourHeaders...) {
			if v, ok := h[name]; ok {
				c.before[name] = v
			}
		}
	}
	// ServeMux itself answers some requests, and these answers need the headers too.
	if !g.offEverywhere[headers] && g.taken[headers] == nil {
		g.setHeaders(h)
	}
	if !g.offEverywhere[cache] && g.taken[cache] == nil {
		h.Set(cacheHeader, "no-store")
	}
	g.routes.ServeHTTP(c, r)
}

func (e *guarded) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c := w.(carrier)
	g := c.guard
	w = c.ResponseWriter
	one := e.gates[r.Method]
	if one == nil && r.Method == http.MethodHead {
		one = e.gates[http.MethodGet]
	}
	if one == nil {
		if !g.answers(w, r, false) {
			return
		}
		w.Header().Set("Allow", e.allow)
		g.refuse(w, r, http.StatusMethodNotAllowed)
		return
	}
	// These two are set already. If a test has taken one out, uses tells the test.
	if !g.uses(headers, one.offHeaders) {
		restore(w.Header(), c.before, one.offHeaders, ourHeaders...)
	}
	if !g.uses(cache, one.offCache) {
		restore(w.Header(), c.before, one.offCache, cacheHeader)
	}
	if !g.answers(w, r, one.offHost) || !g.passes(w, r, one.offCSRF, one.offBody, func(*http.Request) int64 { return one.most }) {
		return
	}
	u, status, err := e.asked.decide(one, r, g.taken)
	if err != nil {
		log := e.asked.log
		if log == nil {
			log = slog.Default()
		}
		log.ErrorContext(r.Context(), "guard: a request was refused because of an error", "route", one.pattern.String(), "error", err)
	}
	if status != http.StatusOK {
		g.refuse(w, r, status)
		return
	}
	one.times.start(w)
	if !one.anyone || r.Context().Value(userKey{}) != nil { // around this one may be another WithRules
		asUser := r.WithContext(context.WithValue(r.Context(), userKey{}, u))
		e.next.ServeHTTP(w, asUser)
		if r.MultipartForm == nil {
			r.MultipartForm = asUser.MultipartForm // the server deletes its files
		}
		return
	}
	e.next.ServeHTTP(w, r)
}

// restore puts back what the headers were before guard set them.
func restore(h, before http.Header, needed bool, names ...string) {
	if !needed {
		return
	}
	for _, name := range names {
		if v, ok := before[name]; ok {
			h[name] = v
		} else {
			delete(h, name)
		}
	}
}

// decide returns 200 if the request may go on. It does not recover from a panic: the handler does not
// run, and the server closes the connection and writes the stack to its log.
func (a *asked) decide(one *gate, r *http.Request, taken map[string]func()) (User, int, error) {
	if one.nobody {
		return User{}, http.StatusNotFound, nil
	}
	if one.anyone {
		return User{}, http.StatusOK, nil
	}
	u, err := a.user(r)
	if err != nil {
		return User{}, http.StatusInternalServerError, fmt.Errorf("asking User: %w", err)
	}
	if u.ID == "" && len(u.Roles) > 0 {
		return User{}, http.StatusInternalServerError, errors.New("User returned roles without an ID")
	}
	for _, role := range u.Roles {
		if !slices.Contains(a.roles, role) {
			return User{}, http.StatusInternalServerError, fmt.Errorf("User returned the role %q, which is neither in Roles nor in Limited", role)
		}
	}
	if one.handler {
		return u, http.StatusOK, nil
	}
	status, err := one.allows(r, u, nil)
	if status != http.StatusOK && len(taken) > 0 {
		status, err = one.again(r, u, taken, status, err)
	}
	return u, status, err
}

// allows says what the rule answers to a user. skip has the parts that a test has taken out, and is nil
// in a program.
func (one *gate) allows(r *http.Request, u User, skip map[string]bool) (int, error) {
	has := func(list []string) bool {
		return skip[roles] && len(list) > 0 ||
			slices.ContainsFunc(list, func(role string) bool { return slices.Contains(u.Roles, role) })
	}
	switch {
	case u.ID == "" && !skip[signIn]:
		return http.StatusUnauthorized, nil
	case one.signedIn || has(one.roles):
		return http.StatusOK, nil
	case !slices.ContainsFunc(one.owners, func(list []string) bool { return list == nil || has(list) }):
		return http.StatusForbidden, nil
	case skip[owner]:
		return http.StatusOK, nil
	}
	for _, k := range one.kinds {
		id := make(map[string]string, len(k.keys))
		for key, placeholder := range k.keys {
			if id[key] = r.PathValue(placeholder); id[key] == "" {
				return http.StatusNotFound, nil
			}
		}
		mine, err := k.owns(r.Context(), u, id)
		if err != nil {
			return http.StatusInternalServerError, fmt.Errorf("asking Owns about %q: %w", k.name, err)
		}
		if !mine {
			return http.StatusNotFound, nil
		}
	}
	return http.StatusOK, nil
}
