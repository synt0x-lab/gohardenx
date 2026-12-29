package guard

import (
	"net/http"
	"time"
)

// Server returns an http.Server that does not wait forever for a slow client:
//
//	ReadHeaderTimeout  10 seconds, for the headers of a request
//	ReadTimeout        1 minute, for the headers and the body
//	WriteTimeout       2 minutes, from the end of the headers to the end of the answer
//	IdleTimeout        2 minutes, between two requests
//
// You can change every field before you start it. h is the handler from WithRules or WithoutRules. Give
// routes that need longer, such as a large upload, more time with Basics.TimeOn.
//
// WriteTimeout does not stop a handler. It runs to its end, but the client does not get the answer.
//
// Server does not limit how many connections one client opens. Use a proxy or a firewall for that.
func Server(addr string, h http.Handler) *http.Server {
	if h == nil { // http.Server would serve http.DefaultServeMux, which nothing protects
		h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { refuse(w, r, http.StatusInternalServerError) })
	}
	return &http.Server{
		Addr: addr, Handler: h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       time.Minute,
		WriteTimeout:      2 * time.Minute,
		IdleTimeout:       2 * time.Minute,
	}
}

// times is what a route has in place of the limits of the server.
type times struct {
	limit time.Duration // 0 keeps those of the server
	none  bool          // no limit at all
}

// start is called when all checks have let the request in: until then, the limits of the server are valid,
// so nobody who is refused gets more time. http.Server sets its own limits again for the next request on
// the same connection.
func (t times) start(w http.ResponseWriter) {
	var until time.Time
	switch {
	case t.none:
	case t.limit > 0:
		until = time.Now().Add(t.limit)
	default:
		return
	}
	// An error means that this writer does not know the connection, for example in a test.
	c := http.NewResponseController(w)
	_, _ = c.SetReadDeadline(until), c.SetWriteDeadline(until)
}
