package attack

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/guard"
)

// served is a small application on a server. The tests set the limits.
func served(set func(*http.Server)) (Spec, *http.Server) {
	a := newTiny()
	s := &http.Server{Handler: a, ErrorLog: log.New(io.Discard, "", 0)}
	if set != nil {
		set(s)
	}
	spec := a.spec()
	spec.Target = Server(s)
	return spec, s
}

var allSlow = []string{slowHeaders, slowBody, slowAnswer, idleClient}

func slowFound(r *report) []string {
	var out []string
	for _, f := range r.findings {
		if slices.Contains(allSlow, f.id) {
			out = append(out, f.id)
		}
	}
	return sorted(out...)
}

type limitCase struct {
	set  func(*http.Server)
	want []string // broken
	// lines are the limits in the report
	lines []string
}

const (
	inHeaders = "for the headers of a request: "
	inBody    = "for the headers and the body: "
	inAnswer  = "for the answer: "
	between   = "between two requests: "
)

var limitCases = map[string]limitCase{
	"no limit": {nil, allSlow, nil},
	"only ReadHeaderTimeout": {func(s *http.Server) { s.ReadHeaderTimeout = 10 * time.Second },
		[]string{slowBody, slowAnswer, idleClient}, []string{inHeaders + "10s"}},
	"only ReadTimeout": {func(s *http.Server) { s.ReadTimeout = time.Minute },
		[]string{slowAnswer}, []string{inHeaders + "1m0s", inBody + "1m0s", between + "1m0s"}},
	"only WriteTimeout": {func(s *http.Server) { s.WriteTimeout = time.Hour },
		[]string{slowHeaders, slowBody, idleClient}, []string{inAnswer + "1h0m0s"}},
	"only IdleTimeout": {func(s *http.Server) { s.IdleTimeout = 2 * time.Minute },
		[]string{slowHeaders, slowBody, slowAnswer}, []string{between + "2m0s"}},
	"no keep-alive, and no limit for the body": {func(s *http.Server) {
		s.ReadHeaderTimeout, s.WriteTimeout = time.Minute, time.Minute
		s.SetKeepAlivesEnabled(false)
	}, []string{slowBody}, []string{inHeaders + "1m0s", inAnswer + "1m0s", between + "closed after the answer"}},
	"never idle": {func(s *http.Server) { s.ReadTimeout, s.WriteTimeout, s.IdleTimeout = time.Minute, time.Minute, -1 },
		[]string{idleClient}, []string{inHeaders + "1m0s", inBody + "1m0s", inAnswer + "1m0s"}},
	"all four": {func(s *http.Server) {
		s.ReadHeaderTimeout, s.ReadTimeout, s.WriteTimeout, s.IdleTimeout = 10*time.Second, time.Minute, 2*time.Minute, 3*time.Minute
	}, nil, []string{inHeaders + "10s", inBody + "1m0s", inAnswer + "2m0s", between + "3m0s"}},
	"an hour": {func(s *http.Server) {
		s.ReadHeaderTimeout, s.ReadTimeout, s.WriteTimeout, s.IdleTimeout = time.Hour, 2*time.Hour, 3*time.Hour, 10*time.Hour
	}, nil, []string{inHeaders + "1h0m0s", inBody + "2h0m0s", inAnswer + "3h0m0s", between + "10h0m0s"}},
	"TimeoutHandler": {func(s *http.Server) {
		s.Handler, s.ReadHeaderTimeout = http.TimeoutHandler(s.Handler, time.Minute, "late"), 10*time.Second
	}, []string{slowBody, slowAnswer, idleClient}, []string{inHeaders + "10s"}},
	"no keep-alive": {func(s *http.Server) {
		s.ReadTimeout, s.WriteTimeout = time.Minute, time.Minute
		s.SetKeepAlivesEnabled(false)
	}, nil, []string{inHeaders + "1m0s", inBody + "1m0s", inAnswer + "1m0s", between + "closed after the answer"}},
	"no keep-alive, and a limit for each request": {eachRequest(5*time.Second, 30*time.Second, 40*time.Second), nil, []string{inHeaders + "5s", inBody + "30s", inAnswer + "40s", between + "closed after the answer"}},
	"hooks": {func(s *http.Server) {
		s.ReadTimeout, s.WriteTimeout = time.Minute, time.Minute
		s.ConnState = func(c net.Conn, _ http.ConnState) { _ = c.RemoteAddr().String() }
		s.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, http.LocalAddrContextKey, c.LocalAddr())
		}
		s.BaseContext = func(l net.Listener) context.Context { _ = l.Addr().String(); return context.Background() }
	}, nil, []string{inHeaders + "1m0s", inBody + "1m0s", inAnswer + "1m0s", between + "1m0s"}},
}

// A client that is slow with what it sends takes the answer, however large: the limit for that is another one.
func TestSlowClientsLargeAnswer(t *testing.T) {
	old := answerSize
	t.Cleanup(func() { answerSize = old }) // after the cases; this test itself is not parallel
	answerSize = 64 << 10
	part := make([]byte, answerSize) // a handler can go on for a moment after the test
	for name, c := range limitCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			spec, _ := served(func(s *http.Server) {
				next := s.Handler
				s.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if who(r) == "" {
						w.WriteHeader(http.StatusUnauthorized)
						for range 4 {
							_, _ = w.Write(part)
						}
						return
					}
					next.ServeHTTP(w, r)
				})
				if c.set != nil {
					c.set(s)
				}
			})
			c.checkSpec(t, name, spec)
		})
	}
}

// eachRequest is an application that sets the limits itself.
func eachRequest(headers, read, write time.Duration) func(*http.Server) {
	return func(s *http.Server) {
		s.ReadHeaderTimeout = headers
		s.SetKeepAlivesEnabled(false)
		next := s.Handler
		s.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c := http.NewResponseController(w)
			_, _ = c.SetReadDeadline(time.Now().Add(read)), c.SetWriteDeadline(time.Now().Add(write))
			next.ServeHTTP(w, r)
		})
	}
}

func (c limitCase) check(t *testing.T, name string) {
	t.Helper()
	spec, _ := served(c.set)
	c.checkSpec(t, name, spec)
}

func (c limitCase) checkSpec(t *testing.T, name string, s Spec) {
	t.Helper()
	began := time.Now()
	r := check(s)
	if got := slowFound(r); !slices.Equal(got, sorted(c.want...)) || r.count(inconclusive) > 0 || len(r.findings) != len(c.want) {
		t.Errorf("%s: want %q, got %q\n%s", name, c.want, got, r)
	}
	for _, line := range c.lines {
		// A slow computer sets a limit of the application itself a little later.
		if !slices.Contains(r.slowLimits, line) && !strings.Contains(name, "each request") {
			t.Errorf("%s: want the limit %q, got %q", name, line, r.slowLimits)
		}
	}
	if len(r.slowLimits) != len(c.lines) {
		t.Errorf("%s: got the limits %q", name, r.slowLimits)
	}
	if took := time.Since(began); took > time.Minute { // far from the longest limits, also on a slow computer
		t.Errorf("%s: it took %v", name, took)
	}
}

func TestSlowClients(t *testing.T) {
	for name, c := range limitCases {
		t.Run(name, func(t *testing.T) { t.Parallel(); c.check(t, name) })
	}
}

// Many at once are what a slow computer is like.
func TestSlowClientsAtOnce(t *testing.T) {
	var all sync.WaitGroup
	for range 4 {
		for name, c := range limitCases {
			all.Go(func() { c.check(t, name) })
		}
	}
	all.Wait()
}

// What cannot be measured is never called a good server, and never a bad one.
func TestSlowClientsUnclear(t *testing.T) {
	const noAnswer = "INCONCLUSIVE  the server does not answer over a connection in memory\n  reason:   it may need a real TCP connection, for example in ConnContext, or speak only HTTP/2. " +
		"If that is right, set SkipChecks[\"SlowClients\"] with a reason; its time limits are then not checked\n"
	tcp := func(c net.Conn) { _ = c.(*net.TCPConn).SetNoDelay(true) }
	for name, c := range map[string]struct {
		set  func(*http.Server)
		want string
	}{
		"ConnContext": {func(s *http.Server) {
			s.ConnContext = func(ctx context.Context, c net.Conn) context.Context { tcp(c); return ctx }
		}, noAnswer},
		"ConnState":   {func(s *http.Server) { s.ConnState = func(c net.Conn, _ http.ConnState) { tcp(c) } }, noAnswer},
		"BaseContext": {func(s *http.Server) { s.BaseContext = func(net.Listener) context.Context { return nil } }, noAnswer},
		"always panics": {func(s *http.Server) {
			s.Handler = http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("secret") })
		}, ""},
		"only HTTP/2": {func(s *http.Server) {
			s.Protocols = new(http.Protocols)
			s.Protocols.SetUnencryptedHTTP2(true)
		}, noAnswer},
		"another protocol": {func(s *http.Server) {
			s.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				c, rw, err := http.NewResponseController(w).Hijack()
				if err != nil { // the attacks before it use no connection
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				defer func() { _ = c.Close() }()
				_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\n")
				_ = rw.Flush()
			})
		}, "\n" + noAnswer},
		"closed": {func(s *http.Server) { _ = s.Close() },
			"INCONCLUSIVE  the server does not answer over a connection in memory\n  reason:   Serve returned: http: Server closed. Give attack.Server a server that nobody has closed\n"},
		"the hook fails when a connection is idle": {func(s *http.Server) {
			s.ReadTimeout, s.WriteTimeout = time.Minute, time.Minute
			s.ConnState = func(_ net.Conn, now http.ConnState) {
				if now == http.StateIdle {
					panic("secret")
				}
			}
		}, "INCONCLUSIVE  GET /me: cannot tell whether the server has a time limit between two requests\n  reason:   the server closed the connection, and no time limit had run out\n"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			began := time.Now()
			spec, _ := served(c.set)
			r := check(spec)
			if c.want == "" { // the attacks before it have noticed
				if r.green() || len(r.slowLimits) > 0 {
					t.Errorf("got\n%s", r)
				}
				return
			}
			others := 0
			if name == "another protocol" {
				others = 3 // no login is alive
			}
			if !strings.Contains(r.String(), c.want) || r.count(inconclusive) != 1+others || r.count(broken) > 0 || strings.Contains(r.String(), "secret") {
				t.Errorf("want\n%s\ngot\n%s", c.want, r)
			}
			if took := time.Since(began); took > time.Minute {
				t.Errorf("it took %v", took)
			}
		})
	}
}

// What the attacks say about a server is what really happens on a network. Only there, the limits are short:
// the attacks need no other ones.
func TestSlowClientsForReal(t *testing.T) {
	const limit = time.Second
	// Windows can take a whole Write, however large, if little is waiting before it. Then the answer is complete
	// although nobody reads. So the handler writes many parts, far more than a system takes in the time of this test.
	part := make([]byte, 64<<10)
	for name, c := range limitCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			parts := 4096
			if name == "TimeoutHandler" { // keeps the whole answer in memory, and then writes it at once
				parts = 256
			}
			spec, _ := served(c.set)
			r := check(spec)
			broken := slowFound(r)
			if len(broken)+len(r.slowLimits) != len(allSlow) || r.count(inconclusive) > 0 {
				t.Fatalf("not every attack has an answer:\n%s", r)
			}
			set := c.set
			if strings.Contains(name, "each request") {
				set = eachRequest(limit, limit, limit)
			}
			_, real := served(func(s *http.Server) {
				next := s.Handler
				s.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.RawQuery == "large" {
						for range parts {
							if _, err := w.Write(part); err != nil {
								return
							}
						}
						return
					}
					next.ServeHTTP(w, r)
				})
				if set != nil {
					set(s)
				}
			})
			for _, d := range []*time.Duration{&real.ReadHeaderTimeout, &real.ReadTimeout, &real.WriteTimeout, &real.IdleTimeout} {
				if *d > 0 {
					*d = limit
				}
			}
			closed := map[string]chan struct{}{}
			var mu sync.Mutex
			ended := func(c net.Conn) chan struct{} {
				mu.Lock()
				defer mu.Unlock()
				key := c.RemoteAddr().String()
				if closed[key] == nil {
					closed[key] = make(chan struct{})
				}
				return closed[key]
			}
			hook := real.ConnState
			real.ConnState = func(c net.Conn, now http.ConnState) {
				if hook != nil {
					hook(c, now)
				}
				if now == http.StateClosed {
					close(ended(c))
				}
			}
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			go func() { _ = real.Serve(l) }()
			defer func() { _ = real.Close() }()
			var all sync.WaitGroup
			for _, id := range allSlow {
				all.Go(func() {
					c, err := net.Dial("tcp", l.Addr().String())
					if err != nil {
						t.Error(err)
						return
					}
					defer func() { _ = c.Close() }()
					const start = "GET /me HTTP/1.1\r\nHost: localhost\r\n"
					switch id {
					case slowHeaders:
						_, _ = io.WriteString(c, start)
					case slowBody:
						_, _ = io.WriteString(c, start+"Content-Length: 2\r\n\r\na")
						go func() { _, _ = io.Copy(io.Discard, c) }() // a client that does not read either is the next one
					case slowAnswer:
						_ = c.(*net.TCPConn).SetReadBuffer(4 << 10)
						go func() { _, _ = io.WriteString(c, strings.Replace(start, "/me", "/me?large", 1)+"\r\n") }()
					case idleClient:
						_, _ = io.WriteString(c, start+"\r\n")
						go func() { _, _ = io.Copy(io.Discard, c) }()
					}
					// The other end has the address of this one.
					done := ended(fromHere{c})
					if slices.Contains(broken, id) {
						select {
						case <-done:
							t.Errorf("%s: the attack says that the server waits for ever, and it has closed the connection", id)
						case <-time.After(3 * limit):
						}
						return
					}
					select {
					case <-done:
					case <-time.After(time.Minute):
						t.Errorf("%s: the attack says that the server has a limit, and it has not closed the connection", id)
					}
				})
			}
			all.Wait()
		})
	}
}

// fromHere is a connection as the server sees it.
type fromHere struct{ net.Conn }

func (c fromHere) RemoteAddr() net.Addr { return c.LocalAddr() }

// The server that gets the slow clients is the one of the test, and no copy: a copy could lack a field.
func TestServerItself(t *testing.T) {
	a := newTiny()
	var s *http.Server
	var mu sync.Mutex
	hosts, seen := []string{}, 0
	s = &http.Server{ReadTimeout: time.Minute, WriteTimeout: time.Minute, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got, ok := r.Context().Value(http.ServerContextKey).(*http.Server); ok {
			mu.Lock()
			seen++
			note(&hosts, r.Method+" "+r.Host+r.URL.String()+" "+r.RemoteAddr+" "+r.Header.Get("X-Test")+r.Header.Get("X-User"))
			mu.Unlock()
			if got != s {
				t.Error("this is another server")
			}
		}
		a.ServeHTTP(w, r)
	})}
	spec := a.spec()
	spec.Target, spec.Hosts = Server(s), []string{"app.example.com"}
	spec.Requests["GET /me"] = Request{Header: map[string]string{"X-Test": "1"}, Query: map[string]string{"q": "2"}}
	r := check(spec)
	if seen != 3 || !slices.Equal(hosts, []string{"GET app.example.com/me?q=2 192.0.2.1:1234 1"}) {
		t.Errorf("%d requests came over a connection: %q\n%s", seen, hosts, r)
	}
}

// goroutines returns the stacks of those that belong to a server or to a wire.
func goroutines() string {
	b := make([]byte, 4<<20)
	b = b[:runtime.Stack(b, true)]
	var out []string
	for one := range strings.SplitSeq(string(b), "\n\n") {
		if strings.Contains(one, "net/http.(*conn).") || strings.Contains(one, "attack.(*wire") {
			out = append(out, one)
		}
	}
	return strings.Join(out, "\n\n")
}

// This test is not parallel, so nothing else has a server while it runs.
func TestServerLeavesNothing(t *testing.T) {
	var mu sync.Mutex
	open := map[net.Conn]string{}
	var all sync.WaitGroup
	for name, c := range limitCases {
		spec, _ := served(func(s *http.Server) {
			if c.set != nil {
				c.set(s)
			}
			s.ConnState = func(c net.Conn, now http.ConnState) {
				mu.Lock()
				defer mu.Unlock()
				if open[c] = name; now == http.StateClosed {
					delete(open, c)
				}
			}
		})
		all.Go(func() { check(spec) })
	}
	all.Wait()
	for i := range 200 { // the server says that it has closed a connection shortly after it did
		mu.Lock()
		of := slices.Sorted(maps.Values(open))
		mu.Unlock()
		left := goroutines()
		if left == "" && len(of) == 0 {
			break
		}
		if i == 199 {
			t.Errorf("connections are open, of %q\n%s", of, left)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// After the attacks, during them and twice at the same time, the server works as before, and stops.
func TestServerStaysUsable(t *testing.T) {
	cert := httptest.NewTLSServer(nil)
	t.Cleanup(cert.Close)
	pair := cert.TLS.Certificates[0]
	limits := func(s *http.Server) { s.ReadTimeout, s.WriteTimeout = time.Minute, time.Minute }
	for name, c := range map[string]struct {
		config *tls.Config // nil without TLS
		proto  int
		keep   bool // s.TLSConfig stays nil until the server is started
	}{
		"plain":            {nil, 1, false},
		"TLS":              {&tls.Config{Certificates: []tls.Certificate{pair}, NextProtos: []string{"http/1.1"}}, 1, false},
		"HTTP/2":           {&tls.Config{Certificates: []tls.Certificate{pair}, NextProtos: []string{"h2", "http/1.1"}}, 2, false},
		"TLS set up later": {&tls.Config{Certificates: []tls.Certificate{pair}}, 2, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			spec, s := served(limits)
			if c.config != nil && !c.keep {
				s.TLSConfig = c.config
			}
			attack := func() {
				var both sync.WaitGroup
				for range 2 {
					both.Go(func() {
						// The spec is the same, and also the application behind it.
						if r := check(spec); !r.green() || len(r.slowLimits) != 4 {
							t.Errorf("got\n%s", r)
						}
					})
				}
				both.Wait()
			}
			attack()
			attack()
			if c.keep {
				s.TLSConfig = c.config
			}
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			ended := make(chan error, 1)
			go func() {
				if c.config == nil {
					ended <- s.Serve(l)
				} else {
					ended <- s.ServeTLS(l, "", "")
				}
			}()
			transport := cert.Client().Transport.(*http.Transport).Clone()
			transport.ForceAttemptHTTP2 = c.proto == 2
			client := &http.Client{Transport: transport}
			ask := func() {
				t.Helper()
				address := "http://" + l.Addr().String()
				if c.config != nil {
					address = "https://" + l.Addr().String()
				}
				req, _ := http.NewRequest("GET", address+"/me", nil)
				req.Header.Set("X-User", "anna")
				res, err := client.Do(req)
				if err != nil {
					t.Errorf("the server does not answer any more: %v", err)
					return
				}
				defer func() { _ = res.Body.Close() }()
				if body, _ := io.ReadAll(res.Body); res.StatusCode != 200 || res.ProtoMajor != c.proto || !strings.Contains(string(body), "I am anna!") {
					t.Errorf("got %s %d %q", res.Proto, res.StatusCode, body)
				}
			}
			ask()
			attack()
			ask()
			ctx, stop := context.WithTimeout(t.Context(), 20*time.Second)
			defer stop()
			client.CloseIdleConnections()
			if err := s.Shutdown(ctx); err != nil {
				t.Errorf("Shutdown: %v", err)
			}
			if err := <-ended; !errors.Is(err, http.ErrServerClosed) {
				t.Errorf("Serve returned %v", err)
			}
		})
	}
}

const slowNotTried = "\nNot tried with slow clients. Give attack.Server the http.Server that your program starts.\n"

func TestSlowInTheReport(t *testing.T) {
	d := newDiary()
	h := guarded(t, d, guard.Basics{Hosts: []string{appHost}, TimeOn: map[string]time.Duration{"POST /entries/{id}": 10 * time.Minute},
		Off: []guard.Off{{Defence: "time", Route: "GET /events", Reason: "it never ends"}}})
	s := d.spec(nil)
	s.Target, s.Hosts = Server(guard.Server(":0", h)), []string{appHost}
	r := check(s)
	for _, want := range []string{
		"\nTime limits of the server, as a visitor to GET /account met them:\n  for the headers of a request: 10s\n  for the headers and the body: 1m0s\n  for the answer: 2m0s\n  between two requests: 2m0s\n",
		"\nSwitched off in guard:\n  time on GET /events: it never ends\n",
		"\nOther time limits in guard than those of the server:\n  POST /entries/{id}: 10m0s\n",
	} {
		if !strings.Contains(r.String(), want) {
			t.Errorf("the report has no\n%s\n%s", want, r)
		}
	}
	if !r.green() || strings.Contains(r.String(), slowNotTried) {
		t.Errorf("got\n%s", r)
	}

	// Without a server, one line says it, and with SkipChecks the reason.
	s = d.spec(h)
	s.Hosts = []string{appHost}
	without := check(s)
	if !without.green() || strings.Count(without.String(), slowNotTried) != 1 || without.held != r.held-4 {
		t.Errorf("%d checks held, and %d with a server:\n%s", without.held, r.held, without)
	}
	for _, target := range []Target{s.Target, Server(guard.Server(":0", h)), Server(&http.Server{Handler: h})} {
		s.Target, s.SkipChecks = target, map[string]string{SlowClients: "nginx waits for them"}
		if r := check(s); !r.green() || strings.Contains(r.String(), slowNotTried) || !strings.Contains(r.String(), "\nSkipped, as SkipChecks says:\n  SlowClients: nginx waits for them\n") || len(r.slowLimits) > 0 {
			t.Errorf("with SkipChecks:\n%s", r)
		}
	}

	// A bad server, and the whole text of one entry.
	spec, _ := served(func(s *http.Server) { s.ReadTimeout, s.IdleTimeout = time.Minute, time.Minute })
	const want = "BROKEN  GHX-SLOW-03  GET /me: a client that does not read the answer is never cut off [CWE-400]\n" +
		"  evidence: the server waited, and had set no time limit. Set WriteTimeout of http.Server, or use guard.Server\n" +
		"  repeat:   over a connection of your own, without a login: GET /me, and read nothing of the answer; if that is short, send the request again and again until the server waits\n" +
		"  new:      this attack is new in v0.6.0, so a test that was green before can fail now\n"
	if r := check(spec); !strings.Contains(r.String(), want) || len(r.findings) != 1 {
		t.Errorf("want\n%s\ngot\n%s", want, r)
	}
	// All four are broken, and that is not the same as not tried.
	spec, _ = served(nil)
	if r := check(spec); r.count(broken) != 4 || strings.Contains(r.String(), slowNotTried) || strings.Contains(r.String(), "Time limits of the server") {
		t.Errorf("without a limit:\n%s", r)
	}
	if r := check(Spec{Target: Server(nil)}); !strings.Contains(r.String(), "the spec is incomplete: no Target") {
		t.Errorf("without a server:\n%s", r)
	}
}

var inDefaultMux = sync.OnceFunc(func() {
	http.HandleFunc("GET /of-the-default-mux", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "here") })
})

// Without a handler, http.Server serves http.DefaultServeMux.
func TestServerWithoutHandler(t *testing.T) {
	inDefaultMux()
	req, _ := http.NewRequest("GET", "http://localhost/of-the-default-mux", nil)
	if got := Server(&http.Server{}).do(req); got.body != "here" {
		t.Errorf("got %+v", got)
	}
}

func TestSlowInFiles(t *testing.T) {
	inFolder(t)
	onDay(t, "2027-01-01 12:00:00")
	run := func(mode string, set func(*http.Server), change ...func(*Spec)) *report {
		s := newTiny().spec()
		if set != nil {
			server := &http.Server{Handler: newTiny()}
			set(server)
			s.Target = Server(server)
		}
		s.Baseline = baseFile
		for _, f := range change {
			f(&s)
		}
		return runFiles(t, s, mode)
	}
	bad, good := limitCases["only ReadTimeout"].set, limitCases["all four"].set
	run(baselineKind, nil)
	if old := readText(t, baseFile); strings.Contains(old, "SLOW") {
		t.Errorf("without a server, the file is\n%s", old)
	}
	wantGreenFiles(t, run("", nil))
	// With SkipChecks, the attacks do not run, so they are no news either.
	wantGreenFiles(t, run("", bad, func(s *Spec) { s.SkipChecks[SlowClients] = "a proxy waits" }))
	wantRed(t, run("", good), "there are attacks that the baseline does not know", "\tGHX-SLOW-01\n\tGHX-SLOW-02\n\tGHX-SLOW-03\n\tGHX-SLOW-04\n")
	wantRed(t, run("", bad), "BROKEN  GHX-SLOW-03")
	run(baselineKind, bad)
	if r := run("", bad); r.count(broken) > 0 || len(r.inBaseline) != 1 {
		t.Errorf("got\n%s", r)
	}
	wantRed(t, run("", limitCases["never idle"].set), "BROKEN  GHX-SLOW-04")

	r := run("", bad, func(s *Spec) {
		s.Baseline = ""
		s.Exceptions = []Exception{{Route: "GET /me", Finding: slowAnswer, Reason: "until the next release", Until: "2027-01-31"}}
	})
	if !r.green() || len(r.accepted) != 1 {
		t.Errorf("with an exception:\n%s", r)
	}
}

// The page of LoginCheck can need a body, and an answer can have others before it.
func TestSlowClientsOtherPages(t *testing.T) {
	limits := limitCases["all four"]
	for name, status := range map[string]int{"103": http.StatusEarlyHints, "100": http.StatusContinue} {
		spec, _ := served(func(s *http.Server) {
			next := s.Handler
			s.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if who(r) == "" {
					w.WriteHeader(status)
				}
				next.ServeHTTP(w, r)
			})
			limits.set(s)
		})
		limits.checkSpec(t, name, spec)
	}

	spec, s := served(limits.set)
	next := s.Handler
	s.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/me" && r.Method != "POST" {
			http.Error(w, "use POST", http.StatusMethodNotAllowed)
			return
		}
		r.Method = "GET"
		next.ServeHTTP(w, r)
	})
	spec.LoginCheck = "POST /me"
	spec.Routes = []string{"POST /me"}
	spec.Rules = access.Rules{"POST /me": access.SignedIn}
	spec.Requests = map[string]Request{"POST /me": {Body: JSON(`{"q":"a body of its own"}`)}}
	limits.checkSpec(t, "POST", spec)
}

// The loss of the limits is proven with another server, because guard cannot take them out.
func TestProveTime(t *testing.T) {
	Prove(t, func(_ *testing.T, off string) Spec {
		spec, s := served(limitCases["all four"].set)
		if off == "time" {
			spec.Target = Server(&http.Server{Handler: s.Handler})
		}
		return spec
	}, "time")
}

// alone is a server whose application does this for a visitor over a connection.
func alone(visitor http.HandlerFunc, set func(*http.Server)) Spec {
	spec, _ := served(func(s *http.Server) {
		limitCases["all four"].set(s)
		if set != nil {
			set(s)
		}
		next := s.Handler
		s.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, ok := w.(*httptest.ResponseRecorder); who(r) == "" && !ok {
				visitor(w, r)
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	return spec
}

// An application can set limits again and again. In a bubble of synctest, the time between takes none.
func TestSlowClientsLimitsAgain(t *testing.T) {
	retry := func(times int) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			c := http.NewResponseController(w)
			for i := 0; times < 0 || i < times; i++ {
				_ = c.SetReadDeadline(time.Now().Add(20 * time.Second))
				if _, err := io.Copy(io.Discard, r.Body); !errors.Is(err, os.ErrDeadlineExceeded) {
					break
				}
				time.Sleep(slowPatience * 2 / 3) // twice that is more than all the patience
			}
			w.Header().Set("Connection", "close")
			w.WriteHeader(http.StatusUnauthorized)
		}
	}
	synctest.Test(t, func(t *testing.T) {
		r := check(alone(retry(3), nil))
		if !r.green() || !slices.Contains(r.slowLimits, inBody+"1m0s") { // three times 20 seconds
			t.Errorf("got %q\n%s", r.slowLimits, r)
		}
	})
	synctest.Test(t, func(t *testing.T) {
		r := check(alone(retry(-1), nil))
		const want = "cannot tell whether the server has a time limit for the headers and the body\n  reason:   the server sets a new limit each time one has run out\n"
		if !strings.Contains(r.String(), want) || len(r.findings) != 1 {
			t.Errorf("got\n%s", r)
		}
	})
}

// A handler that works on after its answer is no idle connection, and one that sets its limit late has one.
func TestSlowClientsLateServer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := check(alone(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "2")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, "no")
			_ = http.NewResponseController(w).Flush()
			time.Sleep(3 * slowSure)
		}, nil))
		if !r.green() || !slices.Contains(r.slowLimits, between+"3m0s") {
			t.Errorf("got %q\n%s", r.slowLimits, r)
		}
	})
	synctest.Test(t, func(t *testing.T) {
		r := check(alone(func(w http.ResponseWriter, r *http.Request) {
			c := http.NewResponseController(w)
			go func() { time.Sleep(slowSure / 2); _ = c.SetReadDeadline(time.Now().Add(20 * time.Second)) }()
			_, _ = io.Copy(io.Discard, r.Body)
			time.Sleep(slowSure)
			w.WriteHeader(http.StatusUnauthorized)
		}, func(s *http.Server) { s.ReadTimeout = 0 }))
		if !slices.Contains(r.slowLimits, inBody+"20s") {
			t.Errorf("got %q\n%s", r.slowLimits, r)
		}
	})
}

// WithHost takes a name that only looks translated, and only the request over HTTP/1.1 has to translate it.
func TestSlowClientsNotSent(t *testing.T) {
	spec, _ := served(limitCases["all four"].set)
	spec.Target = spec.Target.WithHost("xn--ü.example")
	const want = "\nINCONCLUSIVE  GET /me: the request cannot be sent to the server\n  reason:   the pattern or a header is not valid in HTTP/1.1\n"
	if r := check(spec); !strings.Contains(r.String(), want) || len(r.findings) != 1 || len(r.slowLimits) > 0 {
		t.Errorf("want\n%s\ngot\n%s", want, r)
	}
}

// Without a length, only the end of the connection says where an answer ends.
func TestSlowClientsAnswerWithoutLength(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := check(alone(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Transfer-Encoding", "identity")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, "no")
			_ = http.NewResponseController(w).Flush()
		}, nil))
		if want := []string{inHeaders + "10s", inBody + "1m0s", inAnswer + "2m0s", between + "closed after the answer"}; !r.green() || !slices.Equal(r.slowLimits, want) {
			t.Errorf("got %q, want %q\n%s", r.slowLimits, want, r)
		}
	})
}

// Two short waits without a limit are not one long wait.
func TestSlowClientsTwoWaits(t *testing.T) {
	const short = 700 * time.Millisecond
	synctest.Test(t, func(t *testing.T) {
		r := check(alone(func(w http.ResponseWriter, r *http.Request) {
			c := http.NewResponseController(w)
			for _, until := range []time.Duration{0, 20 * time.Second} {
				_ = c.SetReadDeadline(time.Time{})
				go func() { time.Sleep(short); _ = c.SetReadDeadline(time.Now().Add(until)) }()
				_, _ = io.Copy(io.Discard, r.Body)
				time.Sleep(short)
			}
			w.Header().Set("Connection", "close")
			w.WriteHeader(http.StatusUnauthorized)
		}, func(s *http.Server) { s.ReadTimeout = 0 }))
		if !slices.Contains(r.slowLimits, inBody+"20s") || r.count(broken) > 0 {
			t.Errorf("got %q\n%s", r.slowLimits, r)
		}
	})
}

// When the attacks are over, no handler runs any more. There is one exception, as on every server: if a large
// Write of the handler fails, net/http closes the connection at once, and the handler goes on.
func TestSlowClientsWaitForHandlers(t *testing.T) {
	var running, ran atomic.Int32
	check(alone(func(w http.ResponseWriter, r *http.Request) {
		ran.Add(1)
		running.Add(1)
		defer running.Add(-1)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.Copy(io.Discard, r.Body)
		time.Sleep(200 * time.Millisecond)
	}, func(s *http.Server) { s.ReadTimeout, s.WriteTimeout = 0, 0 }))
	if n := running.Load(); n != 0 || ran.Load() == 0 {
		t.Errorf("%d of %d handlers are running", n, ran.Load())
	}
}

func TestLimitAsConfigured(t *testing.T) {
	s := &http.Server{ReadHeaderTimeout: 10 * time.Second, ReadTimeout: time.Minute, WriteTimeout: time.Hour, IdleTimeout: 50 * time.Millisecond}
	for limit, want := range map[time.Duration]time.Duration{
		10*time.Second - 1:               10 * time.Second,
		9200 * time.Millisecond:          10 * time.Second,
		8 * time.Second:                  8 * time.Second, // of the application itself
		time.Minute - 5*time.Millisecond: time.Minute,
		57 * time.Second:                 57 * time.Second,
		time.Hour - time.Millisecond:     time.Hour,
		49 * time.Millisecond:            50 * time.Millisecond,
		30 * time.Millisecond:            30 * time.Millisecond,
		2*time.Hour - 1:                  2 * time.Hour,
	} {
		if got := asConfigured(limit, s); got != want {
			t.Errorf("%v: got %v, want %v", limit, got, want)
		}
	}
}

// SetDeadline is for both sides, and a new limit is another one.
func TestWire(t *testing.T) {
	c := newWire()
	_ = c.SetDeadline(time.Now().Add(-time.Second))
	for range 2 {
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("Read: %v", err)
		}
		if _, err := c.Write([]byte("a")); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("Write: %v", err)
		}
	}
	_ = c.SetDeadline(time.Time{})
	if _, err := c.Write([]byte("a")); err != nil {
		t.Errorf("Write after a new limit: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Error(err)
	}
	for _, err := range []error{c.Close(), c.SetDeadline(time.Time{})} {
		if !errors.Is(err, net.ErrClosed) {
			t.Errorf("after Close: %v", err)
		}
	}
}
