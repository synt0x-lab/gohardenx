package attack

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"net/url"
	"os/exec"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// spyT is a testing.TB that remembers how a tool ended the test, and what it said at the end.
type spyT struct {
	testing.TB
	mu       sync.Mutex
	fatal    string
	logs     []string
	cleanups []func()
}

func (s *spyT) Helper()           {}
func (s *spyT) Cleanup(f func())  { s.cleanups = append(s.cleanups, f) }
func (s *spyT) Fatal(args ...any) { s.fatal = fmt.Sprint(args...); runtime.Goexit() }
func (s *spyT) Log(args ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.logs = append(s.logs, fmt.Sprint(args...))
}
func (s *spyT) Logf(f string, args ...any)   { s.Log(fmt.Sprintf(f, args...)) }
func (s *spyT) Fatalf(f string, args ...any) { s.Fatal(fmt.Sprintf(f, args...)) }

// during runs f like a test, and then what it asked for.
func (s *spyT) during(f func()) (fatal string, logs []string) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			for _, c := range slices.Backward(s.cleanups) {
				c()
			}
		}()
		f()
	}()
	<-done
	return s.fatal, s.logs
}

const dropped1, dropped2 = "X-Frame-Options", "Cache-Control"

func setHeaders(w http.ResponseWriter) {
	w.Header().Set(dropped1, "DENY")
	w.Header()["cache-control"] = []string{"no-store"} // sent as it stands here
	w.Header().Set("X-Other", "stays")
}

// answersOf are ways to answer a request. The headers go out in another way in each.
var answersOf = map[string]http.HandlerFunc{
	"nothing written": func(w http.ResponseWriter, _ *http.Request) { setHeaders(w) },
	"WriteHeader":     func(w http.ResponseWriter, _ *http.Request) { setHeaders(w); w.WriteHeader(http.StatusTeapot) },
	"204":             func(w http.ResponseWriter, _ *http.Request) { setHeaders(w); w.WriteHeader(http.StatusNoContent) },
	"304":             func(w http.ResponseWriter, _ *http.Request) { setHeaders(w); w.WriteHeader(http.StatusNotModified) },
	"Write":           func(w http.ResponseWriter, _ *http.Request) { setHeaders(w); _, _ = w.Write([]byte("text")) },
	"an empty Write":  func(w http.ResponseWriter, _ *http.Request) { setHeaders(w); _, _ = w.Write(nil) },
	"WriteString":     func(w http.ResponseWriter, _ *http.Request) { setHeaders(w); _, _ = io.WriteString(w, "text") },
	"http.Error":      func(w http.ResponseWriter, _ *http.Request) { setHeaders(w); http.Error(w, "no", http.StatusForbidden) },
	"a redirect": func(w http.ResponseWriter, r *http.Request) {
		setHeaders(w)
		http.Redirect(w, r, "/x", http.StatusFound)
	},
	"a large answer":  func(w http.ResponseWriter, _ *http.Request) { setHeaders(w); _, _ = w.Write(make([]byte, 1<<20)) },
	"a second header": func(w http.ResponseWriter, _ *http.Request) { setHeaders(w); w.Header().Add(dropped1, "SAMEORIGIN") },
	"ServeContent": func(w http.ResponseWriter, r *http.Request) {
		setHeaders(w)
		http.ServeContent(w, r, "a.txt", time.Time{}, strings.NewReader("a file"))
	},
	"Copy": func(w http.ResponseWriter, _ *http.Request) {
		setHeaders(w)
		_, _ = io.Copy(w, io.LimitReader(strings.NewReader("a file"), 5))
	},
	"an empty Copy": func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.Copy(w, io.LimitReader(strings.NewReader(""), 5))
		setHeaders(w)
		w.WriteHeader(http.StatusTeapot)
	},
	"Flusher": func(w http.ResponseWriter, _ *http.Request) {
		setHeaders(w)
		w.(http.Flusher).Flush()
		_, _ = io.WriteString(w, "text")
	},
	"Flush at the end": func(w http.ResponseWriter, _ *http.Request) { setHeaders(w); w.(http.Flusher).Flush() },
	"the controller": func(w http.ResponseWriter, _ *http.Request) {
		setHeaders(w)
		if err := http.NewResponseController(w).Flush(); err != nil {
			panic(err)
		}
		_, _ = io.WriteString(w, "text")
	},
	"the controller behind another writer": func(w http.ResponseWriter, _ *http.Request) {
		setHeaders(w)
		if err := http.NewResponseController(wrapped{w}).Flush(); err != nil {
			panic(err)
		}
	},
	"103 before it": func(w http.ResponseWriter, _ *http.Request) {
		setHeaders(w)
		w.WriteHeader(http.StatusEarlyHints)
		setHeaders(w)
		_, _ = io.WriteString(w, "text")
	},
	"103 and nothing": func(w http.ResponseWriter, _ *http.Request) {
		setHeaders(w)
		w.WriteHeader(http.StatusEarlyHints)
		setHeaders(w)
	},
	"deadlines": func(w http.ResponseWriter, _ *http.Request) {
		setHeaders(w)
		c := http.NewResponseController(w)
		if err := errors.Join(c.SetReadDeadline(time.Now().Add(time.Minute)), c.SetWriteDeadline(time.Now().Add(time.Minute)), c.EnableFullDuplex()); err != nil {
			panic(err)
		}
	},
	"trailers": func(w http.ResponseWriter, _ *http.Request) {
		setHeaders(w)
		w.Header().Set("Trailer", "X-Sum, X-Frame-Options")
		_, _ = io.WriteString(w, "text")
		w.(http.Flusher).Flush()
		w.Header().Set("X-Sum", "4")
		w.Header().Set(dropped1, "a trailer")
		w.Header().Set(http.TrailerPrefix+"X-Late", "5")
	},
	"trailers after WriteHeader": func(w http.ResponseWriter, _ *http.Request) {
		withTrailer(w, func() { w.WriteHeader(http.StatusOK) })
	},
	"trailers after Write": func(w http.ResponseWriter, _ *http.Request) {
		withTrailer(w, func() { _, _ = w.Write([]byte("text")) })
	},
	"trailers after WriteString": func(w http.ResponseWriter, _ *http.Request) {
		withTrailer(w, func() { _, _ = io.WriteString(w, "text") })
	},
	"trailers after Copy": func(w http.ResponseWriter, _ *http.Request) {
		withTrailer(w, func() { _, _ = io.Copy(w, io.LimitReader(strings.NewReader("a file"), 5)) })
	},
	"trailers after Flush":           func(w http.ResponseWriter, _ *http.Request) { withTrailer(w, w.(http.Flusher).Flush) },
	"a panic that is caught outside": nil, // see below
}

func withTrailer(w http.ResponseWriter, send func()) {
	setHeaders(w)
	w.Header().Set("Trailer", dropped1)
	send()
	w.Header().Set(dropped1, "a trailer")
}

type wrapped struct{ http.ResponseWriter }

func (w wrapped) Unwrap() http.ResponseWriter { return w.ResponseWriter }

type answer struct {
	status  int
	header  http.Header
	hints   []http.Header // of 1xx
	body    string
	trailer http.Header
	length  int64
}

func ask(t *testing.T, s *httptest.Server, method string) answer {
	t.Helper()
	var a answer
	ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{Got1xxResponse: func(_ int, h textproto.MIMEHeader) error {
		a.hints = append(a.hints, http.Header(h).Clone())
		return nil
	}})
	req, err := http.NewRequestWithContext(ctx, method, s.URL+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	c := *s.Client()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	res.Header.Del("Date")
	a.status, a.header, a.body, a.trailer, a.length = res.StatusCode, res.Header, string(b), res.Trailer, res.ContentLength
	return a
}

func serverFor(t *testing.T, h http.Handler, http2 bool) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(h)
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.EnableHTTP2 = http2
	if http2 {
		s.StartTLS()
	} else {
		s.Start()
	}
	t.Cleanup(s.Close)
	return s
}

// The headers are gone, and nothing else about the answer is different.
func TestDropHeaders(t *testing.T) {
	recovered := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if recover() != nil {
					w.WriteHeader(http.StatusInternalServerError)
				}
			}()
			next.ServeHTTP(w, r)
		})
	}
	for name, h := range answersOf {
		for _, http2 := range []bool{false, true} {
			for _, method := range []string{"GET", "HEAD"} {
				t.Run(fmt.Sprint(name, ", ", method, ", ", http2), func(t *testing.T) {
					h, outer := h, func(h http.Handler) http.Handler { return h }
					if h == nil {
						h, outer = func(w http.ResponseWriter, _ *http.Request) { setHeaders(w); panic("a mistake") }, recovered
					}
					plain := ask(t, serverFor(t, outer(h), http2), method)
					got := ask(t, serverFor(t, outer(DropHeaders(t, h, "x-frame-options", dropped2)), http2), method)
					for _, header := range append([]http.Header{plain.header}, plain.hints...) {
						if header.Get(dropped1) == "" || header.Get(dropped2) == "" {
							t.Fatalf("the headers were not there before: %v", header)
						}
						header.Del(dropped1)
						header.Del(dropped2)
					}
					if !reflect.DeepEqual(got, plain) {
						t.Errorf("got  %+v\nwant %+v", got, plain)
					}
				})
			}
		}
	}
	// A writer that cannot flush may lead to one that can.
	s := serverFor(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		DropHeaders(t, answersOf["the controller"], dropped1, dropped2).ServeHTTP(wrapped{w}, r)
	}), false)
	if a := ask(t, s, "GET"); a.body != "text" || a.header.Get(dropped1)+a.header.Get(dropped2) != "" {
		t.Errorf("behind another writer: %+v", a)
	}
	// It also works where gohardenx calls the handler itself.
	for name, h := range answersOf {
		if h == nil || name == "deadlines" || strings.HasPrefix(name, "103") { // a Recorder cannot do these
			continue
		}
		w := httptest.NewRecorder()
		DropHeaders(t, h, dropped1, dropped2).ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
		if r := w.Result(); r.Header.Get(dropped1)+r.Header.Get(dropped2) != "" || len(r.Header[strings.ToLower(dropped2)]) > 0 || r.Header.Get("X-Other") != "stays" {
			t.Errorf("%s: %v", name, r.Header)
		}
	}
}

// The server adds these by itself if they are missing.
func TestDropHeadersOfTheServer(t *testing.T) {
	for _, http2 := range []bool{false, true} {
		for _, name := range []string{"content-type", "Date"} {
			h := func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "<html>") }
			s := serverFor(t, DropHeaders(t, http.HandlerFunc(h), name), http2)
			res, err := s.Client().Get(s.URL)
			if err != nil {
				t.Fatal(err)
			}
			_ = res.Body.Close()
			if v, there := res.Header[http.CanonicalHeaderKey(name)]; there {
				t.Errorf("%s: %q", name, v)
			}
		}
	}
}

// Applications ask what a writer can do. The answer is the same as without DropHeaders.
func TestDropHeadersKeepsAbilities(t *testing.T) {
	type can struct{ flush, hijack bool }
	ask := func(w http.ResponseWriter) can {
		var c can
		_, c.flush = w.(http.Flusher)
		_, c.hijack = w.(http.Hijacker)
		return c
	}
	var plain, got can
	watch := func(c *can) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { *c = ask(w) })
	}
	type bare struct{ http.ResponseWriter }
	type flusher struct {
		http.ResponseWriter
		http.Flusher
	}
	type hijacker struct {
		http.ResponseWriter
		http.Hijacker
	}
	req, rec := httptest.NewRequest("GET", "/", nil), httptest.NewRecorder()
	for _, w := range []http.ResponseWriter{bare{rec}, flusher{rec, rec}, hijacker{rec, nil}, rec} {
		watch(&plain).ServeHTTP(w, req)
		DropHeaders(t, watch(&got), "X").ServeHTTP(w, req)
		if got != plain {
			t.Errorf("%T: got %+v, want %+v", w, got, plain)
		}
	}
	for _, http2 := range []bool{false, true} {
		plain, got = can{}, can{}
		for _, h := range []http.Handler{watch(&plain), DropHeaders(t, watch(&got), "X")} {
			s := serverFor(t, h, http2)
			res, err := s.Client().Get(s.URL)
			if err != nil {
				t.Fatal(err)
			}
			_ = res.Body.Close()
		}
		if got != plain || !plain.flush || plain.hijack == http2 {
			t.Errorf("http2 %v: got %+v, want %+v", http2, got, plain)
		}
	}

	// The controller finds out that there is nothing to flush, and the headers still go.
	w := httptest.NewRecorder()
	DropHeaders(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if err := http.NewResponseController(w).Flush(); !errors.Is(err, http.ErrNotSupported) {
			t.Errorf("Flush: %v", err)
		}
		setHeaders(w)
	}), dropped1).ServeHTTP(bare{w}, req)
	if w.Header().Get(dropped1) != "" {
		t.Error("the header is there after a Flush that is not possible")
	}
}

type pusher struct {
	http.ResponseWriter
	pushed string
	gone   chan bool
}

func (p *pusher) Push(target string, _ *http.PushOptions) error { p.pushed = target; return nil }
func (p *pusher) CloseNotify() <-chan bool                      { return p.gone }

func TestDropHeadersPassesOn(t *testing.T) {
	p := &pusher{ResponseWriter: httptest.NewRecorder(), gone: make(chan bool, 1)}
	p.gone <- true
	type notifier interface{ CloseNotify() <-chan bool }
	DropHeaders(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if err := w.(http.Pusher).Push("/style.css", nil); err != nil {
			t.Error(err)
		}
		<-w.(notifier).CloseNotify()
	}), "X").ServeHTTP(p, httptest.NewRequest("GET", "/", nil))
	if p.pushed != "/style.css" {
		t.Errorf("pushed %q", p.pushed)
	}
	// Without them, there is an error, and a channel that follows the request.
	ctx, cancel := context.WithCancel(t.Context())
	DropHeaders(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if err := w.(http.Pusher).Push("/style.css", nil); !errors.Is(err, http.ErrNotSupported) {
			t.Errorf("Push: %v", err)
		}
		gone := w.(notifier).CloseNotify()
		select {
		case <-gone:
			t.Error("closed too early")
		default:
		}
		cancel()
		<-gone
	}), "X").ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(ctx, "GET", "/", nil))
}

func TestDropHeadersHijack(t *testing.T) {
	s := serverFor(t, DropHeaders(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			panic(err)
		}
		defer func() { _ = conn.Close() }()
		_, _ = rw.WriteString("HTTP/1.1 200 OK\r\nX-Frame-Options: DENY\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi")
		_ = rw.Flush()
	}), dropped1), false)
	if a := ask(t, s, "GET"); a.body != "hi" || a.header.Get(dropped1) != "DENY" {
		t.Errorf("%+v", a)
	}
}

// A handler that panics is the business of whoever called it.
func TestDropHeadersPanics(t *testing.T) {
	defer func() {
		if got := recover(); got != http.ErrAbortHandler {
			t.Errorf("recovered %v", got)
		}
	}()
	DropHeaders(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }), "X").
		ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
}

func TestToolsMisused(t *testing.T) {
	ok := http.NotFoundHandler()
	for want, f := range map[string]func(testing.TB){
		"DropHeaders needs a handler":                            func(t testing.TB) { DropHeaders(t, nil, "X") },
		"DropHeaders needs the name of at least one header":      func(t testing.TB) { DropHeaders(t, ok) },
		`DropHeaders: "" is not the name of a header`:            func(t testing.TB) { DropHeaders(t, ok, "X", "") },
		`DropHeaders: "Cache-Control: no" is not the name`:       func(t testing.TB) { DropHeaders(t, ok, "Cache-Control: no") },
		"ChangeRequests needs a handler":                         func(t testing.TB) { ChangeRequests(t, nil, func(*http.Request) {}) },
		"ChangeRequests needs a function that changes a request": func(t testing.TB) { ChangeRequests(t, ok, nil) },
	} {
		after := false
		spy := &spyT{}
		if fatal, _ := spy.during(func() { f(spy); after = true }); !strings.HasPrefix(fatal, "gohardenx: "+want) || after {
			t.Errorf("ended with %q, want %q", fatal, want)
		}
	}
}

// If there is nothing to take out, a good defence looks unguarded. The test says why.
func TestToolsWithNothingToDo(t *testing.T) {
	send := func(h http.Handler) { h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/a", nil)) }
	app := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { setHeaders(w) })
	for name, tt := range map[string]struct {
		f    func(testing.TB)
		want []string
	}{
		"there":             {func(t testing.TB) { send(DropHeaders(t, app, "x-frame-options", dropped2)) }, nil},
		"one is missing":    {func(t testing.TB) { send(DropHeaders(t, app, dropped1, "Cache-Contol")) }, []string{"gohardenx: DropHeaders had nothing to remove: no answer had Cache-Contol"}},
		"one of the server": {func(t testing.TB) { send(DropHeaders(t, app, "Content-Type")) }, []string{"gohardenx: DropHeaders had nothing to remove: no answer had Content-Type"}},
		"one of the server, looked at twice": {func(t testing.TB) {
			send(DropHeaders(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusEarlyHints) }), "Content-Type"))
		}, []string{"gohardenx: DropHeaders had nothing to remove: no answer had Content-Type"}},
		"never asked": {func(t testing.TB) { DropHeaders(t, app, dropped1) }, []string{"gohardenx: DropHeaders had nothing to remove: no answer had X-Frame-Options"}},
		"changed":     {func(t testing.TB) { send(ChangeRequests(t, app, func(r *http.Request) { r.Header.Set("A", "b") })) }, nil},
		"changed once": {func(t testing.TB) {
			n := 0
			h := ChangeRequests(t, app, func(r *http.Request) {
				if n++; n == 2 {
					r.Method = "PUT"
				}
			})
			send(h)
			send(h)
			send(h)
		}, nil},
		"not changed": {func(t testing.TB) {
			send(ChangeRequests(t, app, func(r *http.Request) { r.Header.Del("Sec-Fetch-Site") }))
		},
			[]string{"gohardenx: ChangeRequests had nothing to change: every request was the same after it"}},
	} {
		spy := &spyT{}
		if fatal, logs := spy.during(func() { tt.f(spy) }); fatal != "" || !slices.Equal(logs, tt.want) {
			t.Errorf("%s: ended with %q, said %q, want %q", name, fatal, logs, tt.want)
		}
	}
}

type key struct{}

type uncomparable struct {
	context.Context
	_ []int
}

// The application gets what change made of the request, and the original stays as it was.
func TestChangeRequests(t *testing.T) {
	type seen struct {
		method, host, path, pattern, id, uri, raw, a, body string
		length                                             int64
		lengthHeader                                       string
	}
	get := func(r *http.Request) seen {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		return seen{method: r.Method, host: r.Host, path: r.URL.Path, pattern: r.Pattern, id: r.PathValue("id"), uri: r.RequestURI, raw: r.URL.EscapedPath(), a: r.Header.Get("A"), body: string(b),
			length: r.ContentLength, lengthHeader: r.Header.Get("Content-Length")}
	}
	plain := seen{method: "POST", host: "example.com", path: "/docs/a b", pattern: "/docs/{id}", id: "a b", uri: "/docs/a%20b?q=1", raw: "/docs/a%20b", a: "1", body: "a=1&b=2", length: 7, lengthHeader: "7"}
	with := func(f func(*seen)) seen { s := plain; f(&s); return s }
	for name, tt := range map[string]struct {
		change func(*http.Request)
		want   seen
	}{
		"nothing":           {func(*http.Request) {}, plain},
		"a header":          {func(r *http.Request) { r.Header.Set("A", "2") }, with(func(s *seen) { s.a = "2" })},
		"a header in place": {func(r *http.Request) { r.Header["A"][0] = "2" }, with(func(s *seen) { s.a = "2" })},
		"the host":          {func(r *http.Request) { r.Host = "b.test" }, with(func(s *seen) { s.host = "b.test" })},
		"the method":        {func(r *http.Request) { r.Method = "PUT" }, with(func(s *seen) { s.method = "PUT" })},
		"the path": {func(r *http.Request) { r.URL.Path = "/docs/c d" }, with(func(s *seen) {
			s.path, s.id, s.uri, s.raw = "/docs/c d", "c d", "/docs/c%20d?q=1", "/docs/c%20d"
		})},
		"another route": {func(r *http.Request) { r.URL.Path = "/other" }, with(func(s *seen) {
			s.path, s.id, s.uri, s.raw, s.pattern = "/other", "", "/other?q=1", "/other", "/other"
		})},
		"the query":       {func(r *http.Request) { r.URL.RawQuery = "" }, with(func(s *seen) { s.uri = "/docs/a%20b" })},
		"only RequestURI": {func(r *http.Request) { r.RequestURI = "/x" }, with(func(s *seen) { s.uri = "/x" })},
		"both": {func(r *http.Request) { r.URL.Path, r.RequestURI = "/other", "/y" }, with(func(s *seen) {
			s.path, s.id, s.uri, s.raw, s.pattern = "/other", "", "/y", "/other", "/other"
		})},
		"the body": {func(r *http.Request) { r.Body = io.NopCloser(strings.NewReader("long text")) }, with(func(s *seen) { s.body, s.length, s.lengthHeader = "long text", -1, "" })},
		"the body and its length": {func(r *http.Request) { r.Body, r.ContentLength = io.NopCloser(strings.NewReader("long text")), 9 },
			with(func(s *seen) { s.body, s.length, s.lengthHeader = "long text", 9, "9" })},
		"the body, its length and the header": {func(r *http.Request) {
			r.Body, r.ContentLength = io.NopCloser(strings.NewReader("long text")), 9
			r.Header.Set("Content-Length", "8")
		}, with(func(s *seen) { s.body, s.length, s.lengthHeader = "long text", 9, "8" })},
		"the body with a reader around it": {func(r *http.Request) { r.Body = io.NopCloser(io.LimitReader(r.Body, 3)) }, with(func(s *seen) { s.body, s.length, s.lengthHeader = "a=1", -1, "" })},
		"no body":                          {func(r *http.Request) { r.Body = nil }, with(func(s *seen) { s.body, s.length, s.lengthHeader = "", 0, "0" })},
		"NoBody":                           {func(r *http.Request) { r.Body = http.NoBody }, with(func(s *seen) { s.body, s.length, s.lengthHeader = "", 0, "0" })},
		"another request":                  {func(r *http.Request) { *r = *r.WithContext(context.WithValue(r.Context(), key{}, "new")) }, plain},
	} {
		t.Run(name, func(t *testing.T) {
			var got seen
			var inside *http.Request
			m := http.NewServeMux()
			keep := func(_ http.ResponseWriter, r *http.Request) { got, inside = get(r), r }
			m.HandleFunc("/docs/{id}", keep)
			m.HandleFunc("/other", keep)
			body := io.NopCloser(strings.NewReader("a=1&b=2"))
			ctx := context.WithValue(t.Context(), key{}, "old")
			r := httptest.NewRequestWithContext(ctx, "POST", "/docs/a%20b?q=1", nil)
			r.Header, r.Body, r.ContentLength = http.Header{"A": {"1"}, "Content-Length": {"7"}}, body, 7
			before := r.Clone(ctx)
			ChangeRequests(t, m, tt.change).ServeHTTP(httptest.NewRecorder(), r)
			if got != tt.want {
				t.Errorf("got  %+v\nwant %+v", got, tt.want)
			}
			if want := map[bool]string{true: "new", false: "old"}[name == "another request"]; inside.Context().Value(key{}) != want {
				t.Errorf("the context has %v, want %s", inside.Context().Value(key{}), want)
			}
			before.Body = body
			if !reflect.DeepEqual(r.Header, before.Header) || *r.URL != *before.URL || r.Host != before.Host || r.Method != before.Method || r.Body != body || r.ContentLength != 7 ||
				r.RequestURI != before.RequestURI || r.Context() != ctx || r.Pattern != "" {
				t.Errorf("the request itself was changed: %+v", r)
			}
			if name == "nothing" && inside.Body != body {
				t.Errorf("the body is a %T now", inside.Body)
			}
		})
	}
	// An address with an escaped slash: some routers read RawPath.
	r := httptest.NewRequest("GET", "/a%2Fb", nil)
	ChangeRequests(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if r.URL.RawPath != "" || r.URL.Path != "/c" {
			t.Errorf("RawPath %q, Path %q", r.URL.RawPath, r.URL.Path)
		}
	}), func(r *http.Request) { r.URL.Path = "/c" }).ServeHTTP(httptest.NewRecorder(), r)
	ChangeRequests(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if r.URL.RawPath != "/a%2Fb" || r.RequestURI != "/a%2Fb?x=1" {
			t.Errorf("RawPath %q, RequestURI %q", r.URL.RawPath, r.RequestURI)
		}
	}), func(r *http.Request) { r.URL.RawQuery = "x=1" }).ServeHTTP(httptest.NewRecorder(), r)
	// A context that cannot be compared.
	odd := uncomparable{Context: t.Context()}
	ChangeRequests(t, http.NotFoundHandler(), func(*http.Request) {}).ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(odd, "GET", "/", nil))
}

// A form that change reads is still there for the application, and a real server agrees.
func TestChangeRequestsWithAServer(t *testing.T) {
	h := ChangeRequests(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, r.FormValue("name"), " ", r.ContentLength, " ", r.Host == "b.test")
	}), func(r *http.Request) {
		if r.FormValue("name") == "anna" {
			r.Host = "b.test"
		}
		if r.Header.Get("New") != "" {
			b := []byte("name=ben")
			r.Body, r.Form, r.PostForm = io.NopCloser(bytes.NewReader(b)), nil, nil
		}
	})
	s := serverFor(t, h, false)
	for _, tt := range []struct{ again, want string }{{"", "anna 9 true"}, {"1", "ben -1 true"}} {
		req, err := http.NewRequestWithContext(t.Context(), "POST", s.URL, strings.NewReader(url.Values{"name": {"anna"}}.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", formType)
		if tt.again != "" {
			req.Header.Set("New", tt.again)
		}
		res, err := s.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		line, _ := bufio.NewReader(res.Body).ReadString('\n')
		_ = res.Body.Close()
		if line != tt.want {
			t.Errorf("got %q, want %q", line, tt.want)
		}
	}
}

func TestToolsOnlyInTests(t *testing.T) {
	for _, tool := range []string{"Without", "DropHeaders", "ChangeRequests", "ReplaceQueries"} {
		out, err := exec.Command("go", "run", "./testdata/realtools", tool).CombinedOutput()
		if err == nil || !strings.Contains(string(out), "panic: attack: only available in a test binary") {
			t.Errorf("%s: got %v\n%s", tool, err, out)
		}
	}
}

func init() {
	add := func(name string, green bool, want, not []string, run func(*testing.T)) {
		c := proofCases["no proofs"] // for its type
		c.run, c.green, c.want, c.not = run, green, want, not
		proofCases[name] = c
	}
	// The complete application is safe; around says what is put around it to take a defence out.
	proof := func(around func(testing.TB, *proofApp, http.Handler) http.Handler) func(*testing.T) {
		return func(t *testing.T) {
			Prove(t, func(t *testing.T, off string) Spec {
				a := newProofApp()
				s := a.spec(nil)
				if off != "" {
					s.Target = Handler(around(t, a, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						w.Header().Set("X-Content-Type-Options", "nosniff")
						a.ServeHTTP(w, r)
					})))
				}
				return s
			}, "defence")
		}
	}
	guarded := "\nGUARDED  defence:"
	add("DropHeaders", true, []string{guarded, "GHX-HEADER-01"}, []string{"UNGUARDED", "UNPROVEN", "nothing to remove"},
		proof(func(t testing.TB, _ *proofApp, h http.Handler) http.Handler {
			return DropHeaders(t, h, "x-content-type-options")
		}))
	add("DropHeaders, a wrong name", false, []string{"UNGUARDED  defence", "DropHeaders had nothing to remove: no answer had X-Content-Type"}, []string{guarded},
		proof(func(t testing.TB, _ *proofApp, h http.Handler) http.Handler {
			return DropHeaders(t, h, "X-Content-Type")
		}))
	add("DropHeaders, one that protects nothing", false, []string{"UNGUARDED  defence"}, []string{guarded, "GHX-"},
		proof(func(t testing.TB, _ *proofApp, h http.Handler) http.Handler {
			return DropHeaders(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Header().Set("X-Extra", "1"); h.ServeHTTP(w, r) }), "X-Extra")
		}))
	// The application takes every user for the owner of the document.
	asOwner := func(r *http.Request) {
		if rest, ok := strings.CutPrefix(r.URL.Path, "/spaces/"); ok && who(r) != "" {
			owner, _, _ := strings.Cut(rest, "/")
			r.Header.Set("X-User", owner)
		}
	}
	add("ChangeRequests", true, []string{guarded, "GHX-ACCESS-04"}, []string{"UNGUARDED", "UNPROVEN", "nothing to change"},
		proof(func(t testing.TB, _ *proofApp, h http.Handler) http.Handler { return ChangeRequests(t, h, asOwner) }))
	add("ChangeRequests, nothing there", false, []string{"UNGUARDED  defence", "ChangeRequests had nothing to change"}, []string{guarded},
		proof(func(t testing.TB, _ *proofApp, h http.Handler) http.Handler {
			return ChangeRequests(t, h, func(r *http.Request) { r.Header.Del("X-Nobody-Sends-This") })
		}))
	add("ChangeRequests, too much", false, []string{"UNPROVEN  defence"}, []string{guarded, "nothing to change"},
		proof(func(t testing.TB, _ *proofApp, h http.Handler) http.Handler {
			return ChangeRequests(t, h, func(r *http.Request) { r.Header.Del("X-User") })
		}))
}
