package attack

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/synt0x-lab/gohardenx/access"
)

// wantProblem expects a red report that names one reason and never succeeded.
func wantProblem(t *testing.T, s Spec, text string) {
	t.Helper()
	r := check(s)
	if r.green() || r.count(broken) > 0 || !strings.Contains(r.String(), text) {
		t.Errorf("want inconclusive with %q, got:\n%s", text, r)
	}
}

// serve starts the application and counts connections on every address of the
// computer.
func serve(t *testing.T, h http.Handler, listen string) (port string, connections *atomic.Int64) {
	t.Helper()
	port, connections, _ = serveAndLook(t, h, listen)
	return port, connections
}

// serveAndLook also counts the connections that have an address on either end that is not loopback.
func serveAndLook(t *testing.T, h http.Handler, listen string) (port string, connections, foreign *atomic.Int64) {
	t.Helper()
	l, err := net.Listen("tcp", listen)
	if err != nil {
		t.Skipf("cannot listen on %s: %v", listen, err)
	}
	connections, foreign = new(atomic.Int64), new(atomic.Int64)
	s := &http.Server{Handler: h, ReadHeaderTimeout: time.Minute, ConnState: func(c net.Conn, state http.ConnState) {
		if state != http.StateNew {
			return
		}
		for _, a := range []net.Addr{c.LocalAddr(), c.RemoteAddr()} {
			if at, err := netip.ParseAddrPort(a.String()); err != nil || !at.Addr().Unmap().IsLoopback() {
				foreign.Add(1)
				break
			}
		}
		connections.Add(1)
	}}
	go func() { _ = s.Serve(l) }()
	t.Cleanup(func() { _ = s.Close() })
	_, port, _ = net.SplitHostPort(l.Addr().String())
	return port, connections, foreign
}

// outside returns an address of this computer that is not loopback.
func outside() netip.Addr {
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() && !p.Addr().IsLoopback() {
			return p.Addr()
		}
	}
	return netip.MustParseAddr("192.0.2.1") // nobody
}

// nameServer answers every question for an IPv4 address with these.
func nameServer(t *testing.T, addrs ...netip.Addr) {
	t.Helper()
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		q := make([]byte, 1500)
		for {
			n, from, err := c.ReadFrom(q)
			if err != nil {
				return
			}
			end := 12
			for end < n && q[end] != 0 {
				end += int(q[end]) + 1
			}
			end += 5 // the final zero, type and class
			a := append([]byte{}, q[:end]...)
			copy(a[2:], []byte{0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0})
			if q[end-3] == 1 { // type A
				a[7] = byte(len(addrs))
				for _, addr := range addrs {
					ip := addr.As4()
					a = append(append(a, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4), ip[:]...)
				}
			}
			_, _ = c.WriteTo(a, from)
		}
	}()
	old := resolver
	resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "udp", c.LocalAddr().String())
	}}
	t.Cleanup(func() { resolver = old; _ = c.Close() })
}

func TestLoopbackWorks(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "[::1]", "localhost", "[::ffff:127.0.0.1]"} {
		a := newTiny()
		listen := "127.0.0.1:0"
		if host == "[::1]" {
			listen = "[::1]:0"
		}
		port, n := serve(t, a, listen)
		s := a.spec()
		s.Target = Loopback("http://" + host + ":" + port)
		if wantGreen(t, s); n.Load() == 0 {
			t.Errorf("%s: no connection", host)
		}
	}
}

// The server really listens on the other address, so a connection would be seen.
func TestLoopbackRefusesOthers(t *testing.T) {
	const reason = "the target is not on this computer"
	a := newTiny()
	port, n, foreign := serveAndLook(t, a, "0.0.0.0:0")
	s := a.spec()
	try := func(host string) {
		t.Helper()
		n.Store(0)
		s.Target = Loopback("http://" + host + ":" + port)
		wantProblem(t, s, reason)
		if n.Load() != 0 {
			t.Errorf("%s: %d connections", host, n.Load())
		}
	}
	stays := func(host string) {
		t.Helper()
		n.Store(0)
		foreign.Store(0)
		s.Target = Loopback("http://" + host + ":" + port)
		if wantGreen(t, s); n.Load() == 0 || foreign.Load() != 0 {
			t.Errorf("%s: %d connections, %d of them not from and to a loopback address", host, n.Load(), foreign.Load())
		}
	}
	try(outside().String())
	try("[::ffff:" + outside().String() + "]")
	stays("127.0.0.1")
	for _, host := range []string{"0.0.0.0", "[::]"} { // any address
		// On these systems, the net package of Go replaces it by 127.0.0.1 before it connects.
		if slices.Contains([]string{"aix", "freebsd", "openbsd", "windows"}, runtime.GOOS) {
			stays(host)
		} else {
			try(host) // Linux would connect it to the computer itself
		}
	}
	try("[fe80::1]")
	nameServer(t, outside())
	try("notes.example.test")

	// Of two addresses, only the loopback one is used.
	nameServer(t, outside(), netip.MustParseAddr("127.0.0.1"))
	stays("notes.example.test")

	// The server does see a connection from elsewhere, so that the zero above means something.
	if c, err := net.DialTimeout("tcp", net.JoinHostPort(outside().String(), port), time.Second); err == nil {
		_, _ = c.Write([]byte("GET /me HTTP/1.0\r\n\r\n"))
		_, _ = io.ReadAll(c) // the answer comes after the connection was counted
		if _ = c.Close(); foreign.Load() == 0 {
			t.Error("a connection to another address was not noticed")
		}
	}
}

func TestOnlyLoopback(t *testing.T) {
	for address, want := range map[string]bool{
		"127.0.0.1:80": true, "127.8.8.8:80": true, "[::1]:80": true, "[::ffff:127.0.0.1]:80": true,
		"[::ffff:192.0.2.1]:80": false, "192.0.2.1:80": false, "[2001:db8::1]:80": false, "[::]:80": false, "0.0.0.0:80": false,
		"localhost:80": false, "": false,
	} {
		if got := onlyLoopback("tcp", address, nil) == nil; got != want {
			t.Errorf("%q: %v", address, got)
		}
	}
}

func TestLoopbackChecksEveryConnection(t *testing.T) {
	a := newTiny()
	port, n := serve(t, a, "0.0.0.0:0")
	nameServer(t, netip.MustParseAddr("127.0.0.1"))
	s := a.spec()
	s.Target = Loopback("http://notes.example.test:" + port)
	before := int64(0)
	login := s.Actors[1].Login
	s.Actors[1].Login = func() (Auth, error) { // the name moves while the test runs
		if before == 0 {
			before = n.Load()
			nameServer(t, outside())
		}
		return login()
	}
	wantProblem(t, s, "the target is not on this computer")
	if n.Load() != before {
		t.Errorf("%d connections after the name moved", n.Load()-before)
	}
}

// What Auth does to the address of the request does not lead it elsewhere.
func TestLoopbackIgnoresOtherAddress(t *testing.T) {
	a, other := newTiny(), newTiny()
	port, _ := serve(t, a, "127.0.0.1:0")
	otherPort, n := serve(t, other, "127.0.0.1:0")
	s := a.spec()
	s.Target = Loopback("http://127.0.0.1:" + port)
	for i := range s.Actors {
		login := s.Actors[i].Login
		s.Actors[i].Login = func() (Auth, error) {
			auth, err := login()
			return func(r *http.Request) error { r.URL.Host = "127.0.0.1:" + otherPort; return auth(r) }, err
		}
	}
	if wantGreen(t, s); n.Load() != 0 {
		t.Error("another server was asked")
	}
}

// Go reads these once, at the first request.
func init() {
	_ = os.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	_ = os.Unsetenv("NO_PROXY")
	_ = os.Unsetenv("no_proxy")
}

func TestLoopbackFollowsNothing(t *testing.T) {
	other := newTiny()
	otherPort, n := serve(t, other, "127.0.0.1:0")
	a := newTiny()
	a.HandleFunc("GET /away", a.in(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.1:"+otherPort+"/me", http.StatusFound)
	}))
	var absolute atomic.Bool
	port, _ := serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.RequestURI, "/") {
			absolute.Store(true)
		}
		a.ServeHTTP(w, r)
	}), "127.0.0.1:0")
	nameServer(t, netip.MustParseAddr("127.0.0.1"))
	s := a.spec()
	s.Routes = a.Routes()
	s.Rules["GET /away"] = access.SignedIn
	s.Target = Loopback("http://notes.example.test:" + port)
	wantGreen(t, s)
	if n.Load() != 0 || absolute.Load() {
		t.Errorf("redirect followed %d times, request for a proxy: %v", n.Load(), absolute.Load())
	}
}

func TestLoopbackLimits(t *testing.T) {
	oldTime, oldSize := answerTime, answerSize
	answerSize = 1000
	defer func() { answerTime, answerSize = oldTime, oldSize }()
	never := func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }
	for name, tt := range map[string]struct {
		answer http.HandlerFunc
		want   string
	}{
		"large": {func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(make([]byte, 1001)) }, "the answer is too large"},
		"slow":  {never, "the target did not answer in time"},
		"endless": {func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_ = http.NewResponseController(w).Flush()
			never(w, r)
		}, "the target did not answer in time"},
		"crash":   {func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }, "the target gave no complete answer"},
		"largest": {func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(make([]byte, 1000)) }, ""},
	} {
		t.Run(name, func(t *testing.T) {
			a := newTiny()
			a.HandleFunc("GET /odd", a.in(tt.answer))
			port, _ := serve(t, a, "127.0.0.1:0")
			s := a.spec()
			s.Routes = a.Routes()
			s.Rules["GET /odd"] = access.SignedIn
			s.Target = Loopback("http://127.0.0.1:" + port)
			send := s.Target.do
			s.Target.do = func(r *http.Request) exchange {
				answerTime = time.Minute // a slow computer is no slow target
				if r.URL.Path == "/odd" && strings.Contains(tt.want, "in time") {
					answerTime = 100 * time.Millisecond // whatever it is, no answer comes
				}
				return send(r)
			}
			if tt.want == "" {
				wantGreen(t, s)
				return
			}
			wantProblem(t, s, "GET /odd: "+tt.want)
		})
	}
	a := newTiny()
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	_ = l.Close()
	s := a.spec()
	s.Target = Loopback("http://" + l.Addr().String())
	wantProblem(t, s, "nothing listens on the address of the target")
	// The same from Windows, on every system.
	windows := &net.OpError{Op: "dial", Err: os.NewSyscallError("connectex", refusedOnWindows)}
	if got := networkProblem(windows); got.title != "nothing listens on the address of the target" || !got.global {
		t.Errorf("on Windows: %+v", got)
	}
}

// demanding answers only over HTTPS and only for one host.
func demanding(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.Host != "notes.example.test" {
			http.Redirect(w, r, "https://notes.example.test"+r.URL.Path, http.StatusMovedPermanently)
			return
		}
		if o := r.Header.Get("Origin"); o != "" && o != "https://notes.example.test" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		h.ServeHTTP(w, r)
	})
}

func TestHTTPSAndHost(t *testing.T) {
	a := newTiny()
	a.HandleFunc("POST /save", a.in(func(http.ResponseWriter, *http.Request) {}))
	// The address of the request in the redirect names the host, too.
	a.HandleFunc("GET /page", func(w http.ResponseWriter, r *http.Request) {
		if who(r) == "" {
			http.Redirect(w, r, "/login?next=https://"+r.Host+r.URL.Path, http.StatusFound)
		}
	})
	a.HandleFunc("GET /login-check", func(w http.ResponseWriter, r *http.Request) {
		if who(r) == "" {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("I am " + who(r) + "!"))
	})
	s := a.spec()
	s.Routes = a.Routes()
	s.LoginCheck = "GET /login-check"
	for _, p := range []string{"POST /save", "GET /page", "GET /login-check"} {
		s.Rules[p] = access.SignedIn
	}
	h := demanding(a)
	s.Target = Handler(h).WithHTTPS().WithHost("notes.example.test")
	wantGreen(t, s)
	for _, target := range []Target{Handler(h), Handler(h).WithHTTPS(), Handler(h).WithHost("notes.example.test")} {
		if s.Target = target; check(s).green() {
			t.Error("green without what the application demands")
		}
	}

	server := httptest.NewUnstartedServer(h)
	server.Config.ErrorLog = quiet
	server.StartTLS()
	defer server.Close()
	s.Target = Loopback(server.URL).WithHost("notes.example.test").WithCertificate(server.Certificate())
	wantGreen(t, s)
	s.Target = Loopback(server.URL).WithHost("notes.example.test")
	wantProblem(t, s, "the certificate of the target is not trusted")
	s.Target = Loopback(server.URL).WithHost("notes.example.test").WithCertificate(newCertificate(t, nil).Leaf)
	wantProblem(t, s, "the certificate of the target is not trusted")
}

func TestCertificateSignedByOwn(t *testing.T) {
	ca := newCertificate(t, nil)
	leaf := newCertificate(t, &ca)
	a := newTiny()
	server := httptest.NewUnstartedServer(a)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{leaf}, MinVersion: tls.VersionTLS13}
	server.Config.ErrorLog = quiet
	server.StartTLS()
	defer server.Close()
	s := a.spec()
	s.Target = Loopback(server.URL).WithCertificate(ca.Leaf)
	wantGreen(t, s)
}

// newCertificate signs with the parent, or with itself.
func newCertificate(t *testing.T, parent *tls.Certificate) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: parent == nil, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	signer, signerKey := c, any(key)
	if parent != nil {
		signer, signerKey = parent.Leaf, parent.PrivateKey
	}
	der, err := x509.CreateCertificate(rand.Reader, c, signer, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

// A pattern with a host keeps it.
func TestPatternHostWins(t *testing.T) {
	a := newTiny()
	a.HandleFunc("GET api.example.test/x", a.in(func(http.ResponseWriter, *http.Request) {}))
	s := a.spec()
	s.Routes = a.Routes()
	s.Rules["GET api.example.test/x"] = access.SignedIn
	s.Target = Handler(a).WithHost("notes.example.test")
	wantGreen(t, s)
}

func TestBadTargets(t *testing.T) {
	a := newTiny()
	s := a.spec()
	cert := newCertificate(t, nil).Leaf
	for _, target := range []Target{
		Loopback(""), Loopback("127.0.0.1:80"), Loopback("ftp://127.0.0.1"), Loopback("http://"), Loopback("http://127.0.0.1/app"),
		Loopback("http://anna:pw@127.0.0.1"), Loopback("http://127.0.0.1?x=1"), Loopback("http://127.0.0.1#x"),
		Loopback("http://127.0.0.1").WithHTTPS(), Loopback("http://127.0.0.1").WithCertificate(cert), Loopback("https://127.0.0.1").WithCertificate(nil),
		Handler(a).WithCertificate(cert), Handler(a).WithHTTPS().WithCertificate(cert),
		Handler(a).WithHost(""), Handler(a).WithHost("a/b"), Handler(a).WithHost("a b"), Handler(a).WithHost("anna@b"), Handler(a).WithHost("https://a"),
	} {
		s.Target = target
		r := check(s)
		wantProblem(t, s, "the spec is incomplete: bad Target")
		if strings.Contains(r.String(), "pw") {
			t.Error("the report repeats the address")
		}
	}
}
