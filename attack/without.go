package attack

import (
	"context"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/synt0x-lab/gohardenx/internal/seam"
)

// The tools in this file and in queries.go take a defence out from the outside, for the build
// function of Prove. They need a testing.TB, and outside a test binary they panic, so that they
// never become a switch in the real program.
//
// If a tool finds nothing to take out, Prove would call a good defence unguarded. So each of them
// writes a line at the end of the test then.

// Without returns the handler of package guard with one of its defences taken out. h itself does not
// change.
//
//	h, err := guard.WithoutRules(app, guard.Basics{})
//	...
//	trace := &attack.Trace{}
//	if off != "" {
//		h = attack.Without(t, h, trace, off)
//	}
//	return attack.Spec{Target: attack.Handler(h), Trace: trace, ...}
//
// defence is "headers", "cache", "host", "csrf" or "body". "cache" is Cache-Control: no-store, and "headers" are
// all others that guard sets. Where the defence would have looked at a request, Without calls
// trace.Ran with its name, so a Proof can have it in Runs. trace may be nil.
//
// The attacks notice the loss of "body" only on a route with Request.MaxBody, and that of "host" only with
// Spec.Hosts.
//
// The handler of guard.WithRules has three more, for the rules. An error of User or Owns still refuses
// the request without them, and access.Nobody stays closed.
//
//   - "sign-in": a visitor counts as somebody who is signed in, and is the zero User. So whoever sends
//     no login gets in where the rule has access.SignedIn. A visitor still has no role and owns
//     nothing: where the rule has only Roles and Owner, these refuse the request as well, and the
//     loss of "sign-in" shows nothing. Prove "roles" or "owner" there.
//   - "roles": whoever is signed in has each role that the rule names, also in WithRole.
//   - "owner": every object in the address, of each kind, belongs to whoever is signed in and has a
//     role from WithRole, if there is one.
//
// For these three, Without calls trace.Ran only where a request gets in because of the loss, and not
// wherever the defence would have looked. So name them in Runs: where another part of the rule refuses
// the same request, the Proof is then UNPROVEN and says that no attack got that far. Without Runs, it
// would be UNGUARDED, as if the test had missed something.
//
// h must be the handler that guard returned, before anything else is put around it.
func Without(t testing.TB, h http.Handler, trace *Trace, defence string) http.Handler {
	t.Helper()
	onlyInTests()
	if seam.Without == nil {
		t.Fatal("gohardenx: Without needs the handler that package guard returned")
	}
	var ran atomic.Bool
	out, err := seam.Without(h, defence, func() {
		ran.Store(true)
		trace.Ran(defence)
	})
	if err != nil {
		t.Fatalf("gohardenx: Without: %v", err)
	}
	t.Cleanup(func() {
		switch {
		case ran.Load():
		case slices.Contains([]string{"sign-in", "roles", "owner"}, defence):
			t.Logf("gohardenx: Without has taken out %q, and no request got in because of that: none tried it, or another part of the rule refused it as well", defence)
		default:
			t.Logf("gohardenx: Without had nothing to take out: %q would have looked at no request", defence)
		}
	})
	return out
}

// DropHeaders removes headers from every answer of next, to show that the attacks notice when
// they are missing.
//
//	case "no-store":
//		s.Target = attack.Handler(attack.DropHeaders(t, app, "Cache-Control"))
//
// It does not matter whether a name has capital letters. Trailers stay, and so do Content-Length and
// what else the server itself adds. The answers may be of any kind, also streams and answers before
// the last one, such as 103. A handler that takes over the connection with Hijack writes to it
// directly, and then nothing is removed.
func DropHeaders(t testing.TB, next http.Handler, names ...string) http.Handler {
	t.Helper()
	onlyInTests()
	if next == nil {
		t.Fatal("gohardenx: DropHeaders needs a handler")
	}
	if len(names) == 0 {
		t.Fatal("gohardenx: DropHeaders needs the name of at least one header")
	}
	d := &headerDrop{names: slices.Clone(names), found: make([]atomic.Bool, len(names))}
	for _, name := range names {
		if strings.Trim(name, "!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" || name == "" {
			t.Fatalf("gohardenx: DropHeaders: %q is not the name of a header", name)
		}
	}
	t.Cleanup(func() {
		for i, name := range d.names {
			if !d.found[i].Load() {
				t.Logf("gohardenx: DropHeaders had nothing to remove: no answer had %s", name)
			}
		}
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a := &dropped{ResponseWriter: w, drop: d, ctx: r.Context()}
		defer a.before() // the handler may write nothing, and then the server sends the headers
		next.ServeHTTP(a.sameAs(w), r)
	})
}

type headerDrop struct {
	names []string
	found []atomic.Bool
}

// from removes the headers. A handler may have put a name into the map in another case, and then
// it is sent like that.
func (d *headerDrop) from(h http.Header) {
	for key := range h {
		for i, name := range d.names {
			if strings.EqualFold(key, name) {
				if len(h[key]) > 0 {
					d.found[i].Store(true)
				}
				delete(h, key)
			}
		}
	}
	for _, name := range d.names {
		// The server adds these two if they are missing, but not if they are there without a value.
		if key := http.CanonicalHeaderKey(name); key == "Content-Type" || key == "Date" {
			h[key] = nil
		}
	}
}

// dropped is the ResponseWriter that the application gets. Its headers are those of the real one, so
// they have to go right before each way in which they can be sent.
type dropped struct {
	http.ResponseWriter
	drop *headerDrop
	ctx  context.Context // of the request
	sent bool            // the headers are; what the handler sets now is a trailer
}

func (a *dropped) before() {
	if !a.sent {
		a.drop.from(a.Header())
	}
}

func (a *dropped) WriteHeader(code int) {
	a.before()
	a.sent = a.sent || code >= 200 || code == http.StatusSwitchingProtocols
	a.ResponseWriter.WriteHeader(code)
}

func (a *dropped) Write(b []byte) (int, error) {
	a.before()
	a.sent = true
	return a.ResponseWriter.Write(b)
}

func (a *dropped) WriteString(s string) (int, error) {
	a.before()
	a.sent = true
	return io.WriteString(a.ResponseWriter, s)
}

// ReadFrom keeps the fast way in which a server sends a file.
func (a *dropped) ReadFrom(src io.Reader) (int64, error) {
	a.before()
	n, err := io.Copy(a.ResponseWriter, src)
	a.sent = a.sent || n > 0 // an empty file sends no headers yet
	return n, err
}

// FlushError is what http.ResponseController looks for first. Without it, the controller would go on
// to the real writer and send the headers.
func (a *dropped) FlushError() error {
	a.before()
	err := http.NewResponseController(a.ResponseWriter).Flush()
	a.sent = a.sent || err == nil
	return err
}

// Unwrap is for the deadlines and the other settings of http.ResponseController. They send nothing.
func (a *dropped) Unwrap() http.ResponseWriter { return a.ResponseWriter }

// Push is only possible with HTTP/2, and its contract has an error for that.
func (a *dropped) Push(target string, opts *http.PushOptions) error {
	if p, ok := a.ResponseWriter.(http.Pusher); ok {
		return p.Push(target, opts)
	}
	return http.ErrNotSupported
}

// CloseNotify is out of use, but some frameworks stop with a panic if it is missing.
func (a *dropped) CloseNotify() <-chan bool {
	if n, ok := a.ResponseWriter.(interface{ CloseNotify() <-chan bool }); ok {
		return n.CloseNotify()
	}
	gone := make(chan bool, 1)
	context.AfterFunc(a.ctx, func() { gone <- true })
	return gone
}

type droppedFlusher struct{ *dropped }

func (a droppedFlusher) Flush() { _ = a.FlushError() }

type (
	droppedHijacker struct {
		*dropped
		http.Hijacker
	}
	droppedFlushHijacker struct {
		droppedFlusher
		http.Hijacker
	}
)

// sameAs returns a writer that is a Flusher or a Hijacker only if w is: applications ask for these,
// and do something else without them.
func (a *dropped) sameAs(w http.ResponseWriter) http.ResponseWriter {
	_, flusher := w.(http.Flusher)
	h, hijacker := w.(http.Hijacker)
	switch {
	case flusher && hijacker:
		return droppedFlushHijacker{droppedFlusher{a}, h}
	case flusher:
		return droppedFlusher{a}
	case hijacker:
		return droppedHijacker{a, h}
	}
	return a
}

// ChangeRequests lets change edit a copy of every request before next gets it, for example to
// remove the header that a defence looks at.
//
//	case "csrf":
//		s.Target = attack.Handler(attack.ChangeRequests(t, app, func(r *http.Request) {
//			trace.Ran("csrf")
//			r.Header.Del("Sec-Fetch-Site")
//		}))
//
// change gets every request, also those of ordinary users, so it must leave alone what the defence
// does not look at. Otherwise the application may break for another reason, and that looks like a
// defence that works. It runs while the application answers, for several requests at once if the
// application gets them so. It must not end the test, as t.Fatal does.
//
// The copy has the context of the request. If change edits r.URL, the application finds the route
// for the new address; the host is r.Host. If it reads r.Body, it must put a new one there. The length
// of a new body is then unknown to the application, unless change sets r.ContentLength.
func ChangeRequests(t testing.TB, next http.Handler, change func(*http.Request)) http.Handler {
	t.Helper()
	onlyInTests()
	if next == nil {
		t.Fatal("gohardenx: ChangeRequests needs a handler")
	}
	if change == nil {
		t.Fatal("gohardenx: ChangeRequests needs a function that changes a request")
	}
	var changed atomic.Bool
	t.Cleanup(func() {
		if !changed.Load() {
			t.Log("gohardenx: ChangeRequests had nothing to change: every request was the same after it")
		}
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := r.Clone(r.Context())
		if editRequest(r, c, change) {
			changed.Store(true)
		}
		next.ServeHTTP(w, c)
	})
}

// sameBody is the body that change sees. Bodies cannot always be compared, and pointers can.
type sameBody struct{ io.ReadCloser }

// editRequest calls change for c, a copy of r, and makes the parts of c fit each other again. It
// reports whether anything is different.
func editRequest(r, c *http.Request, change func(*http.Request)) bool {
	var mark *sameBody
	if r.Body != nil {
		mark = &sameBody{r.Body}
		c.Body = mark
	}
	change(c)

	address := c.URL.String() != r.URL.String()
	if address {
		if c.URL.RawPath != "" && c.URL.EscapedPath() != c.URL.RawPath {
			c.URL.RawPath = "" // it is the old one
		}
		if c.RequestURI == r.RequestURI {
			c.RequestURI = c.URL.RequestURI() // some routers read this one
		}
	}
	b, kept := c.Body.(*sameBody)
	same := kept && b == mark || c.Body == nil && r.Body == nil
	switch {
	case same:
		c.Body = r.Body
	case c.Body == nil || c.Body == http.NoBody:
		c.Body = http.NoBody
		if c.ContentLength == r.ContentLength {
			c.ContentLength = 0
		}
	case c.ContentLength == r.ContentLength:
		c.ContentLength = -1
	}
	if (!same || c.ContentLength != r.ContentLength) && c.Header.Get("Content-Length") == r.Header.Get("Content-Length") {
		c.Header.Del("Content-Length")
		if c.ContentLength >= 0 && r.Header.Get("Content-Length") != "" {
			c.Header.Set("Content-Length", strconv.FormatInt(c.ContentLength, 10))
		}
	}
	return address || !same || c.Method != r.Method || c.Host != r.Host || c.RequestURI != r.RequestURI || c.RemoteAddr != r.RemoteAddr ||
		c.ContentLength != r.ContentLength || c.TLS != r.TLS || !reflect.DeepEqual(c.Header, r.Header) ||
		!reflect.DeepEqual(c.Form, r.Form) || !reflect.DeepEqual(c.PostForm, r.PostForm) || !sameContext(c.Context(), r.Context())
}

func sameContext(a, b context.Context) bool {
	x, y := reflect.ValueOf(a), reflect.ValueOf(b)
	return x.Type() == y.Type() && x.Comparable() && y.Comparable() && x.Equal(y)
}
