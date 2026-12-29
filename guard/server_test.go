package guard_test

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/guard"
)

var inDefaultMux = sync.OnceFunc(func() { http.HandleFunc("GET /in-the-default-mux", ok) })

func TestServer(t *testing.T) {
	s := guard.Server("127.0.0.1:8080", http.HandlerFunc(ok))
	if s.Addr != "127.0.0.1:8080" || s.ReadHeaderTimeout != 10*time.Second || s.ReadTimeout != time.Minute || s.WriteTimeout != 2*time.Minute || s.IdleTimeout != 2*time.Minute {
		t.Errorf("got %+v", s)
	}
	if rec := send(s.Handler, "GET", "/", ""); rec.Body.String() != "reached" {
		t.Errorf("got %q", rec.Body)
	}
	inDefaultMux()
	if rec := send(guard.Server("", nil).Handler, "GET", "/in-the-default-mux", ""); rec.Code != 500 || rec.Body.String() != "Internal Server Error\n" {
		t.Errorf("without a handler: got %d %q", rec.Code, rec.Body)
	}
	if other := guard.Server("", nil); other == guard.Server("", nil) {
		t.Error("two servers are the same one")
	}
}

// pipes is a listener for connections in memory. Together with synctest, an hour takes no time.
type pipes struct {
	next chan net.Conn
	done chan struct{}
	once sync.Once
}

func (l *pipes) Accept() (net.Conn, error) {
	select {
	case c := <-l.next:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *pipes) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *pipes) Addr() net.Addr { return &net.TCPAddr{} }
func (l *pipes) dial() net.Conn {
	a, b := net.Pipe()
	l.next <- b
	return a
}

// inMemory starts the server. Call it in a bubble of synctest.
func inMemory(t *testing.T, s *http.Server) *pipes {
	l := &pipes{next: make(chan net.Conn), done: make(chan struct{})}
	s.ErrorLog = log.New(io.Discard, "", 0)
	go func() { _ = s.Serve(l) }()
	t.Cleanup(func() { _ = s.Close() })
	return l
}

// limitsMet is an application that says for how long it could read the body and write the answer.
type limitsMet struct {
	mu          sync.Mutex
	read, write time.Duration // -1 if it was more than a day
	reached     int
}

func (m *limitsMet) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	began := time.Now()
	_, err := io.Copy(io.Discard, r.Body)
	read := time.Since(began)
	if err == nil && r.Header.Get("Write") != "" {
		began = time.Now()
		for err == nil {
			_, err = w.Write(make([]byte, 64<<10))
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reached++
	if m.read = read; r.Header.Get("Write") != "" {
		m.write = time.Since(began)
	}
}

func (m *limitsMet) got() (reached int, read, write time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reached, m.read, m.write
}

// open sends a request without the last byte of its body, and returns how long the server keeps the
// connection, or a day.
func open(l *pipes, method, address, header string, length int) (kept time.Duration, answer string) {
	c := l.dial()
	defer func() { _ = c.Close() }()
	began := time.Now()
	_ = c.SetDeadline(began.Add(24 * time.Hour))
	go func() {
		_, _ = fmt.Fprintf(c, "%s %s HTTP/1.1\r\n%sContent-Length: %d\r\n\r\na", method, address, header, length)
	}()
	var all bytes.Buffer
	_, _ = io.Copy(&all, c)
	line, _, _ := strings.Cut(all.String(), "\r\n")
	return time.Since(began).Truncate(time.Second), line
}

const (
	day    = 24 * time.Hour
	asAnn  = "Host: app.example.com\r\nUser: ann,user\r\n"
	tenMin = 10 * time.Minute
)

// timed returns the same application behind both ways in. Only WithRules knows who is allowed.
func timed(t *testing.T, m http.Handler) map[string]http.Handler {
	t.Helper()
	b := guard.Basics{
		Hosts:  []string{"app.example.com"},
		TimeOn: map[string]time.Duration{"POST /notes/{id}": tenMin, "GET /slow": tenMin},
		Off:    []guard.Off{reason("time", "POST /free"), reason("time", "GET /events")},
	}
	mine := access.Owner("note").WithRole("user")
	a := newApp(access.Rules{"POST /notes/{id}": mine, "GET /slow": anyone, "POST /free": anyone, "GET /events": anyone, "POST /plain": anyone})
	for _, route := range []string{"POST /notes/{id}", "GET /slow", "POST /free", "GET /events", "POST /plain"} {
		a.mux.Handle(route, m)
	}
	a.config.Basics = b
	h := a.start(t)
	if a.log.Len() > 0 {
		t.Errorf("the log has %q", a.log.String())
	}
	return map[string]http.Handler{"WithRules": h, "WithoutRules": around(t, m, b)}
}

var anyone = access.Roles("user", "admin")

// A route has its own time only when all checks have let the request in. Everybody else keeps the limits
// of the server.
func TestTimeAfterChecks(t *testing.T) {
	const minute = time.Minute
	for _, c := range []struct {
		name, method, address, header string
		length                        int
		kept, withoutRules            time.Duration
		// answer is for WithRules, and also for WithoutRules if that keeps it as long. When the time of TimeOn
		// is over, it is so for the answer too.
		answer string
	}{
		{"allowed", "POST", "/notes/ann-1", asAnn, 2, tenMin, tenMin, ""},
		{"off", "POST", "/free", asAnn, 2, day, day, ""},
		{"no entry", "POST", "/plain", asAnn, 2, minute, minute, "HTTP/1.1 200 OK"},
		{"GET", "GET", "/slow", asAnn, 2, tenMin, tenMin, ""},
		{"HEAD", "HEAD", "/slow", asAnn, 2, tenMin, tenMin, ""},
		{"GET, off", "GET", "/events", asAnn, 2, day, day, ""},
		{"HEAD, off", "HEAD", "/events", asAnn, 2, day, day, ""},
		{"401", "POST", "/notes/ann-1", "Host: app.example.com\r\n", 2, minute, tenMin, "HTTP/1.1 401 Unauthorized"},
		{"401, off", "POST", "/free", "Host: app.example.com\r\n", 2, minute, day, "HTTP/1.1 401 Unauthorized"},
		{"403", "POST", "/free", "Host: app.example.com\r\nUser: tom,token\r\n", 2, minute, day, "HTTP/1.1 403 Forbidden"},
		{"404", "POST", "/notes/bob-1", asAnn, 2, minute, tenMin, "HTTP/1.1 404 Not Found"},
		{"413", "POST", "/notes/ann-1", asAnn, 1<<20 + 1, 0, 0, "HTTP/1.1 413 Request Entity Too Large"},
		{"413, off", "POST", "/free", asAnn, 1<<20 + 1, 0, 0, "HTTP/1.1 413 Request Entity Too Large"},
		{"421", "POST", "/notes/ann-1", "Host: evil.example\r\nUser: ann,user\r\n", 2, minute, minute, "HTTP/1.1 421 Misdirected Request"},
		{"421, off", "POST", "/free", "Host: evil.example\r\nUser: ann,user\r\n", 2, minute, minute, "HTTP/1.1 421 Misdirected Request"},
		{"another site", "POST", "/notes/ann-1", asAnn + "Sec-Fetch-Site: cross-site\r\n", 2, minute, minute, "HTTP/1.1 403 Forbidden"},
		{"another site, off", "POST", "/free", asAnn + "Sec-Fetch-Site: cross-site\r\n", 2, minute, minute, "HTTP/1.1 403 Forbidden"},
	} {
		quiet(t)
		m := &limitsMet{}
		for name, h := range timed(t, m) {
			want, answer := c.kept, c.answer
			if name == "WithoutRules" {
				if want = c.withoutRules; want != c.kept {
					answer = "" // the application itself would say no
				}
			}
			synctest.Test(t, func(t *testing.T) {
				before, _, _ := m.got()
				kept, got := open(inMemory(t, guard.Server("", h)), c.method, c.address, c.header, c.length)
				synctest.Wait() // also for the handler
				after, read, _ := m.got()
				if kept != want || answer != "" && got != answer {
					t.Errorf("%s, %s: the server kept the connection for %v and said %q, want %v and %q", name, c.name, kept, got, want, answer)
				}
				refused := answer != "" && !strings.HasSuffix(answer, "200 OK")
				if refused && after != before || !refused && want != day && (after != before+1 || read != want) {
					t.Errorf("%s, %s: the handler ran %d times and could read for %v", name, c.name, after-before, read)
				}
			})
		}
	}
}

// The time for the answer begins at the same moment.
func TestTimeForTheAnswer(t *testing.T) {
	for address, want := range map[string]time.Duration{"POST /notes/ann-1": tenMin, "POST /plain": 2 * time.Minute, "POST /free": -1} {
		m := &limitsMet{}
		for name, h := range timed(t, m) {
			synctest.Test(t, func(t *testing.T) {
				before, _, _ := m.got()
				c := inMemory(t, guard.Server("", h)).dial()
				method, path, _ := strings.Cut(address, " ")
				_, _ = fmt.Fprintf(c, "%s %s HTTP/1.1\r\n%sWrite: 1\r\nContent-Length: 1\r\n\r\na", method, path, asAnn)
				time.Sleep(day)
				reached, _, write := m.got()
				if want < 0 {
					if reached != before {
						t.Errorf("%s, %s: the answer was cut off after %v", name, address, write)
					}
				} else if reached != before+1 || write != want {
					t.Errorf("%s, %s: the answer was cut off after %v, want %v", name, address, write, want)
				}
				_ = c.Close()
				synctest.Wait()
			})
		}
	}
}

// The next request on the same connection has the limits of the server again, also if that has none.
func TestTimeIsForOneRequest(t *testing.T) {
	for _, first := range []string{"/notes/ann-1", "/free"} {
		for _, limits := range []bool{true, false} {
			m := &limitsMet{}
			for name, h := range timed(t, m) {
				synctest.Test(t, func(t *testing.T) {
					s := guard.Server("", h)
					if !limits {
						s = &http.Server{Handler: h}
					}
					c := inMemory(t, s).dial()
					defer func() { _ = c.Close() }()
					from := bufio.NewReader(c)
					_, _ = fmt.Fprintf(c, "POST %s HTTP/1.1\r\n%sContent-Length: 1\r\n\r\na", first, asAnn)
					res, err := http.ReadResponse(from, nil)
					if err != nil || res.StatusCode != 200 || res.Close {
						t.Fatalf("%s: got %v, %v", name, res, err)
					}
					_ = res.Body.Close()
					time.Sleep(time.Minute)
					began := time.Now()
					_ = c.SetReadDeadline(began.Add(day))
					_, _ = fmt.Fprintf(c, "POST /plain HTTP/1.1\r\n%sContent-Length: 2\r\n\r\na", asAnn)
					_, _ = io.Copy(io.Discard, from)
					want := day
					if limits {
						want = time.Minute
					}
					if got := time.Since(began).Truncate(time.Second); got != want {
						t.Errorf("%s, after %s, limits %t: the server kept the connection for %v", name, first, limits, got)
					}
				})
			}
		}
	}
}

func TestTimeWithHTTP2(t *testing.T) {
	for address, want := range map[string]time.Duration{"/notes/ann-1": tenMin, "/plain": time.Minute, "/free": day} {
		m := &limitsMet{}
		for name, h := range timed(t, m) {
			synctest.Test(t, func(t *testing.T) {
				before, _, _ := m.got()
				s := guard.Server("", h)
				s.Protocols = new(http.Protocols)
				s.Protocols.SetUnencryptedHTTP2(true)
				l := inMemory(t, s)
				client := &http.Transport{Protocols: s.Protocols, DialContext: func(context.Context, string, string) (net.Conn, error) { return l.dial(), nil }}
				defer client.CloseIdleConnections()
				ask := func(user string) (int, time.Duration) {
					body, more := io.Pipe()
					defer func() { _ = more.Close() }()
					ctx, stop := context.WithTimeout(t.Context(), day)
					defer stop()
					r, _ := http.NewRequestWithContext(ctx, "POST", "http://app.example.com"+address, body)
					r.Header.Set("User", user)
					began := time.Now()
					res, err := client.RoundTrip(r)
					code := 0
					if err == nil {
						code = res.StatusCode
						if res.ProtoMajor != 2 {
							t.Errorf("%s: got %s", name, res.Proto)
						}
						_ = res.Body.Close()
					}
					return code, time.Since(began)
				}
				_, took := ask("ann,user")
				synctest.Wait() // also for the handler
				after, read, _ := m.got()
				if took != want || want != day && (after != before+1 || read != want) {
					t.Errorf("%s, %s: the request ended after %v, and the handler read for %v, want %v", name, address, took, read, want)
				}
				if name == "WithRules" {
					if code, took := ask(""); code != 401 || took != 0 {
						t.Errorf("%s: a visitor got %d after %v", address, code, took)
					}
				}
			})
		}
	}
}

// Without a way to the connection, the request is answered as always, and nothing goes to the log.
func TestTimeWithoutConnection(t *testing.T) {
	var text lockedBuffer
	b := guard.Basics{TimeOn: map[string]time.Duration{"GET /slow": time.Hour}, Off: []guard.Off{reason("time", "GET /events")}}
	h := around(t, http.HandlerFunc(ok), b)
	out, flags := log.Writer(), log.Flags()
	defer func() { log.SetOutput(out); log.SetFlags(flags) }()
	log.SetOutput(&text)
	old := slog.Default()
	defer slog.SetDefault(old)
	slog.SetDefault(slog.New(slog.NewTextHandler(&text, nil)))
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(struct{ http.ResponseWriter }{w}, r) // and no Unwrap
	}))
	srv.Config.ErrorLog = log.New(&text, "", 0)
	srv.Start()
	defer srv.Close()
	for _, address := range []string{"/slow", "/events", "/slow"} {
		res, err := srv.Client().Get(srv.URL + address)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if res.StatusCode != 200 || string(body) != "reached" {
			t.Errorf("%s: got %d %q", address, res.StatusCode, body)
		}
	}
	if text.String() != "" {
		t.Errorf("the log has %q", text.String())
	}
}

// GET stands for HEAD too, with a rule for HEAD of its own or without.
func TestHeadLikeGet(t *testing.T) {
	m := &limitsMet{}
	b := guard.Basics{Hosts: []string{"app.example.com"}, TimeOn: map[string]time.Duration{"GET /slow": tenMin},
		Off: []guard.Off{reason("time", "GET /events"), reason("host", "GET /events")}}
	rules := access.Rules{"GET /slow": access.Public, "GET /events": access.Public}
	for _, own := range []bool{false, true} {
		if own {
			rules["HEAD /slow"], rules["HEAD /events"] = access.Public, access.Public
		}
		a := newApp(rules)
		for route := range rules {
			a.mux.Handle(route, m)
		}
		a.config.Basics = b
		clear(a.config.Owns)
		for name, h := range map[string]http.Handler{"WithRules": a.start(t), "WithoutRules": around(t, m, b)} {
			for address, want := range map[string]time.Duration{"/slow": tenMin, "/events": day} {
				header := "Host: app.example.com\r\n"
				if want == day {
					header = "Host: 10.0.0.1\r\n"
				}
				synctest.Test(t, func(t *testing.T) {
					if kept, _ := open(inMemory(t, guard.Server("", h)), "HEAD", address, header, 2); kept != want {
						t.Errorf("%s, own rule %t: HEAD %s was kept for %v, want %v", name, own, address, kept, want)
					}
				})
			}
		}
	}
	// HEAD can also have a time of its own.
	b = guard.Basics{TimeOn: map[string]time.Duration{"GET /slow": tenMin, "HEAD /slow": time.Hour}}
	a := newApp(access.Rules{"GET /slow": access.Public, "HEAD /slow": access.Public})
	a.mux.Handle("GET /slow", m)
	a.mux.Handle("HEAD /slow", m)
	a.config.Basics = b
	clear(a.config.Owns)
	for name, h := range map[string]http.Handler{"WithRules": a.start(t), "WithoutRules": around(t, m, b)} {
		for method, want := range map[string]time.Duration{"GET": tenMin, "HEAD": time.Hour} {
			synctest.Test(t, func(t *testing.T) {
				if kept, _ := open(inMemory(t, guard.Server("", h)), method, "/slow", "Host: x\r\n", 2); kept != want {
					t.Errorf("%s: %s was kept for %v, want %v", name, method, kept, want)
				}
			})
		}
	}
}

func TestStartErrorsOfTimes(t *testing.T) {
	const errors = "guard: the application cannot start, "
	hour := func(routes ...string) map[string]time.Duration {
		out := map[string]time.Duration{}
		for _, route := range routes {
			out[route] = time.Hour
		}
		return out
	}
	for want, b := range map[string]guard.Basics{
		`Off "time": it needs a Route; the time limits of the whole server are fields of http.Server`: {Off: []guard.Off{reason("time", "")}},
		`Off "time" on "GET /a": TimeOn has a time for the same route`:                                {TimeOn: hour("GET /a"), Off: []guard.Off{reason("time", "GET /a")}},
		`Off "time" on "HEAD /a": TimeOn has a time for the same route`:                               {TimeOn: hour("GET /a"), Off: []guard.Off{reason("time", "HEAD /a")}},
		`Off "time" on "GET /a": TimeOn has a time for the same route` + " ":                          {TimeOn: hour("HEAD /a"), Off: []guard.Off{reason("time", "GET /a")}},
		`Off "time" on "HEAD /a": the entry for GET is also valid for HEAD`:                           {Off: []guard.Off{reason("time", "GET /a"), reason("time", "HEAD /a")}},
		`Off "time" on "GET /a": it is there twice`:                                                   {Off: []guard.Off{reason("time", "GET /a"), reason("time", "GET /a")}},
		`TimeOn "GET /a": the time must be more than 0`:                                               {TimeOn: map[string]time.Duration{"GET /a": 0}},
		`TimeOn "GET /a": the time must be more than 0` + " ":                                         {TimeOn: map[string]time.Duration{"GET /a": -time.Second}},
	} {
		want := errors + "1 mistake:\n  " + strings.TrimSpace(want)
		if _, err := guard.WithoutRules(http.HandlerFunc(ok), b); err == nil || err.Error() != want {
			t.Errorf("WithoutRules: got\n%v\nwant\n%s", err, want)
		}
		a := newApp(access.Rules{"GET /a": access.Public, "HEAD /a": access.Public}, "GET /a", "HEAD /a")
		clear(a.config.Owns)
		a.config.Basics = b
		if _, err := guard.WithRules(&a.mux, a.config); err == nil || err.Error() != want {
			t.Errorf("WithRules: got\n%v\nwant\n%s", err, want)
		}
	}
	for want, on := range map[string][]string{
		`TimeOn "upload": a route needs a method and an address, such as "POST /upload"`:                           {"upload"},
		`TimeOn "GET /a/": the address must not end with a slash`:                                                  {"GET /a/"},
		`TimeOn "GET /{x}/b": it fits some of the same addresses as another route here, and neither is more exact`: {"GET /a/{y}", "GET /{x}/b"},
	} {
		if _, err := guard.WithoutRules(http.HandlerFunc(ok), guard.Basics{TimeOn: hour(on...)}); err == nil || err.Error() != errors+"1 mistake:\n  "+want {
			t.Errorf("got\n%v\nwant\n%s", err, want)
		}
	}
	for route, why := range map[string]string{"GET /nowhere": "Rules has no such route", "/a": "a route needs a method, as in Rules"} {
		a := newApp(access.Rules{"GET /a": access.Public}, "GET /a")
		clear(a.config.Owns)
		a.config.Basics = guard.Basics{TimeOn: hour(route)}
		if _, err := guard.WithRules(&a.mux, a.config); err == nil || err.Error() != fmt.Sprintf("%s1 mistake:\n  TimeOn %q: %s", errors, route, why) {
			t.Errorf("got\n%v", err)
		}
	}
}

// On a real server, with limits that are short: what takes longer needs an entry, and a WebSocket does not.
func TestLongAnswers(t *testing.T) {
	const limit = time.Second // also for the handshake of TLS on a slow computer
	const long = 5 * limit / 2
	quiet(t)
	mux := http.NewServeMux()
	// events and download send for longer than the server allows. The last line shows that all came.
	stream := func(w http.ResponseWriter, _ *http.Request) {
		c := http.NewResponseController(w)
		for range 10 {
			if _, err := io.WriteString(w, "data: x\n\n"); err != nil || c.Flush() != nil {
				return
			}
			time.Sleep(long / 10)
		}
		_, _ = io.WriteString(w, "data: end\n\n")
	}
	upload := func(w http.ResponseWriter, r *http.Request) {
		if n, err := io.Copy(io.Discard, r.Body); err != nil || n != 11 {
			http.Error(w, "the body was cut off", http.StatusRequestTimeout)
			return
		}
		_, _ = io.WriteString(w, "end")
	}
	for _, kind := range []string{"free", "timed", "plain"} {
		mux.HandleFunc("GET /events/"+kind, stream)
		mux.HandleFunc("POST /upload/"+kind, upload)
	}
	mux.HandleFunc("GET /socket", func(w http.ResponseWriter, _ *http.Request) {
		c, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = c.Close() }()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		_ = rw.Flush()
		for {
			b, err := rw.ReadByte()
			if err != nil {
				return
			}
			_ = rw.WriteByte(b)
			_ = rw.Flush()
		}
	})
	h := around(t, mux, guard.Basics{
		TimeOn: map[string]time.Duration{"GET /events/timed": time.Minute, "POST /upload/timed": time.Minute},
		Off:    []guard.Off{reason("time", "GET /events/free"), reason("time", "POST /upload/free")},
	})
	var all sync.WaitGroup
	for _, http2 := range []bool{false, true} {
		srv := httptest.NewUnstartedServer(nil)
		srv.Config = guard.Server("", h)
		srv.Config.ReadHeaderTimeout, srv.Config.ReadTimeout, srv.Config.WriteTimeout, srv.Config.IdleTimeout = limit, limit, limit, limit
		srv.Config.ErrorLog = log.New(io.Discard, "", 0)
		srv.EnableHTTP2 = http2
		srv.StartTLS()
		get := func(kind string) bool {
			res, err := srv.Client().Get(srv.URL + "/events/" + kind)
			if err != nil {
				return false
			}
			defer func() { _ = res.Body.Close() }()
			all, err := io.ReadAll(res.Body)
			if want := map[bool]int{false: 1, true: 2}[http2]; res.ProtoMajor != want {
				t.Errorf("got %s", res.Proto)
			}
			return err == nil && strings.HasSuffix(string(all), "data: end\n\n")
		}
		post := func(kind string) bool {
			body, more := io.Pipe()
			go func() {
				for range 11 {
					if _, err := more.Write([]byte("x")); err != nil {
						return
					}
					time.Sleep(long / 10)
				}
				_ = more.Close()
			}()
			res, err := srv.Client().Post(srv.URL+"/upload/"+kind, "", body)
			_ = body.Close()
			if err != nil {
				return false
			}
			defer func() { _ = res.Body.Close() }()
			all, _ := io.ReadAll(res.Body)
			return string(all) == "end"
		}
		for kind, want := range map[string]bool{"free": true, "timed": true, "plain": false} {
			all.Go(func() {
				if got := get(kind); got != want {
					t.Errorf("HTTP/2 %t: GET /events/%s came as a whole: %t", http2, kind, got)
				}
			})
			all.Go(func() {
				if got := post(kind); got != want {
					t.Errorf("HTTP/2 %t: POST /upload/%s arrived as a whole: %t", http2, kind, got)
				}
			})
		}
		defer srv.Close()
	}
	defer all.Wait()

	srv := httptest.NewUnstartedServer(nil)
	srv.Config = guard.Server("", h)
	srv.Config.ReadHeaderTimeout, srv.Config.ReadTimeout, srv.Config.WriteTimeout, srv.Config.IdleTimeout = limit, limit, limit, limit
	srv.Start()
	defer srv.Close()
	c, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(time.Minute))
	_, _ = io.WriteString(c, "GET /socket HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	from := bufio.NewReader(c)
	if res, err := http.ReadResponse(from, nil); err != nil || res.StatusCode != 101 {
		t.Fatalf("got %v, %v", res, err)
	}
	for range 3 {
		time.Sleep(limit * 2 / 3)
		if _, err := c.Write([]byte("a")); err != nil {
			t.Fatal(err)
		}
		if b, err := from.ReadByte(); err != nil || b != 'a' {
			t.Fatalf("the WebSocket was cut off: %v", err)
		}
	}
}

// A time for GET is not one for another method of the same address, and "time" and "host" are two things.
func TestTimeIsForOneMethod(t *testing.T) {
	m := &limitsMet{}
	b := guard.Basics{
		Hosts: []string{"app.example.com"}, TimeOn: map[string]time.Duration{"GET /slow": tenMin},
		Off: []guard.Off{reason("host", "GET /events"), reason("time", "HEAD /events")},
	}
	rules := access.Rules{"GET /slow": access.Public, "POST /slow": access.Public, "GET /events": access.Public, "HEAD /events": access.Public}
	a := newApp(rules)
	for route := range rules {
		a.mux.Handle(route, m)
	}
	a.config.Basics = b
	clear(a.config.Owns)
	for name, h := range map[string]http.Handler{"WithRules": a.start(t), "WithoutRules": around(t, m, b)} {
		for route, want := range map[string]time.Duration{"GET /slow": tenMin, "POST /slow": time.Minute, "GET /events": time.Minute, "HEAD /events": day} {
			method, address, _ := strings.Cut(route, " ")
			synctest.Test(t, func(t *testing.T) {
				if kept, _ := open(inMemory(t, guard.Server("", h)), method, address, "Host: app.example.com\r\n", 2); kept != want {
					t.Errorf("%s: %s was kept for %v, want %v", name, route, kept, want)
				}
			})
		}
	}
}
