package attack

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/synt0x-lab/gohardenx/internal/seam"
)

// Target is the application under attack. Handler, Server and Loopback return one.
type Target struct {
	do     func(*http.Request) exchange
	scheme string       // http if empty
	host   string       // localhost if empty
	addr   string       // of a server, host and port
	wrong  string       // why it cannot be used
	server *http.Server // of Server
}

// exchange is what came back. Its content never goes into a message.
type exchange struct {
	status int
	header http.Header
	body   string
	host   string    // the request was sent to
	failed *problem  // no usable answer came
	guard  *seam.Met // nil over a network
}

// Handler attacks a handler in memory, without a network.
func Handler(h http.Handler) Target {
	if h == nil {
		return Target{}
	}
	return Target{do: func(req *http.Request) (out exchange) {
		ctx, guard := seam.Listen(req.Context())
		// A server turns a panic into a broken connection. Here it counts as
		// a server error. The value may hold secrets, so it is dropped.
		defer func() {
			if recover() != nil {
				out = exchange{status: http.StatusInternalServerError, header: http.Header{}}
			}
			out.guard = guard
		}()
		req.RequestURI = req.URL.RequestURI()
		req.RemoteAddr = "192.0.2.1:1234"
		if req.URL.Scheme == "https" {
			req.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true, ServerName: req.URL.Hostname()}
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req.WithContext(ctx))
		res := rec.Result()
		return exchange{status: res.StatusCode, header: res.Header, body: rec.Body.String()}
	}}
}

// Server attacks the handler of s, like Handler. It also checks with slow clients that s has time
// limits. It opens no port: s gets connections in memory. So give it the server that your program
// starts, for example from a function that both call, and close it only after the attacks. s stays
// usable, but do not start it with TLS afterwards; make a new one for that.
func Server(s *http.Server) Target {
	if s == nil {
		return Target{}
	}
	// The server too looks at its field only when a request comes.
	t := Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := s.Handler
		if h == nil {
			h = http.DefaultServeMux
		}
		h.ServeHTTP(w, r)
	}))
	t.server = s
	return t
}

// Limits for one answer from a server. Tests lower them.
var (
	answerTime = 10 * time.Second
	answerSize = 10 << 20
)

// Loopback attacks a server that runs on this computer, such as
// "http://127.0.0.1:8080". The address has a scheme and a host, and no path.
//
// Every connection is checked for the address that is really used, so a name
// that points to another computer is refused before anything is sent to it. Only
// the question to the name server may leave the computer. Redirects are not
// followed and proxy settings are ignored. An answer that takes longer than ten
// seconds or is larger than 10 MiB makes the result inconclusive.
//
// If the server uses package guard, nothing here notices it. The report does not list which of its
// defences are switched off. With guard.WithRules, the test does not fail if Spec.Snapshot is missing,
// or if Spec.Routes lacks a route that the guard serves. Only Handler can see that.
func Loopback(address string) Target {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Hostname() == "" ||
		u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" {
		return Target{wrong: "the address for Loopback must be like \"http://127.0.0.1:8080\", without a path"}
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	t := Target{scheme: u.Scheme, host: u.Host, addr: net.JoinHostPort(u.Hostname(), port)}
	t.do = overNetwork(t.addr, nil)
	return t
}

// WithHTTPS makes a Handler see its requests as HTTPS requests. For Loopback, the
// scheme is part of the address.
func (t Target) WithHTTPS() Target {
	if t.addr != "" {
		t.wrong = "WithHTTPS is for Handler; give Loopback an address that starts with https://"
	}
	t.scheme = "https"
	return t
}

// WithHost sets the host that every request names, also those of the anonymous
// visitor, such as "app.example.test". It does not change where Loopback
// connects to. A route whose pattern has a host keeps that one.
func (t Target) WithHost(host string) Target {
	if u, err := url.Parse("http://" + host + "/"); err != nil || u.Hostname() == "" || u.Host != host {
		t.wrong = "WithHost needs a host name, with a port if necessary, and nothing else"
	}
	t.host = host
	return t
}

// WithCertificate makes Loopback accept this certificate and those that it
// signed, for any name. Without it, a certificate must be one that this computer
// trusts, and it must be for the host of the request.
func (t Target) WithCertificate(cert *x509.Certificate) Target {
	if t.addr == "" || t.scheme != "https" || cert == nil {
		if t.wrong == "" {
			t.wrong = "WithCertificate needs a certificate and a Loopback address that starts with https://"
		}
		return t
	}
	t.do = overNetwork(t.addr, cert)
	return t
}

func (t Target) origin(p pattern) (scheme, host string) {
	scheme, host = t.scheme, t.host
	if scheme == "" {
		scheme = "http"
	}
	if host == "" {
		host = "localhost"
	}
	if p.host != "" {
		host = p.host
	}
	return scheme, host
}

var errNotLoopback = errors.New("not a loopback address")

// onlyLoopback runs after the name was looked up and before the connection is
// made, once for each address.
func onlyLoopback(_, address string, _ syscall.RawConn) error {
	a, err := netip.ParseAddrPort(address)
	if err != nil || !a.Addr().IsLoopback() {
		return errNotLoopback
	}
	return nil
}

// resolver is replaced in tests.
var resolver = net.DefaultResolver

func overNetwork(addr string, cert *x509.Certificate) func(*http.Request) exchange {
	transport := &http.Transport{
		Proxy: nil,
		// The address of the request is not used, so nothing can lead elsewhere.
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			d := net.Dialer{Control: onlyLoopback, Resolver: resolver}
			return d.DialContext(ctx, "tcp", addr)
		},
		// A request on a used connection could be sent twice.
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: 1 << 20,
	}
	if cert != nil {
		transport.TLSClientConfig = &tls.Config{
			InsecureSkipVerify: true, // replaced by VerifyConnection, which ignores only the name
			VerifyConnection: func(s tls.ConnectionState) error {
				if err := signedBy(cert, s.PeerCertificates); err != nil {
					return &tls.CertificateVerificationError{UnverifiedCertificates: s.PeerCertificates, Err: err}
				}
				return nil
			},
		}
	}
	return func(req *http.Request) exchange {
		ctx, cancel := context.WithTimeout(req.Context(), answerTime)
		defer cancel()
		// RoundTrip and not a Client: no redirects and no cookies of its own.
		res, err := transport.RoundTrip(req.WithContext(ctx))
		if err != nil {
			return exchange{failed: networkProblem(err)}
		}
		defer func() { _ = res.Body.Close() }()
		var body bytes.Buffer
		n, err := io.Copy(&body, io.LimitReader(res.Body, int64(answerSize)+1))
		if err != nil {
			return exchange{failed: networkProblem(err)}
		}
		if n > int64(answerSize) {
			return exchange{failed: &problem{title: "the answer is too large", reason: "only the first 10 MiB would have been read", status: res.StatusCode}}
		}
		return exchange{status: res.StatusCode, header: res.Header, body: body.String()}
	}
}

func signedBy(cert *x509.Certificate, chain []*x509.Certificate) error {
	if len(chain) == 0 {
		return errors.New("no certificate")
	}
	if chain[0].Equal(cert) {
		return nil
	}
	roots, between := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(cert)
	for _, c := range chain[1:] {
		between.AddCert(c)
	}
	_, err := chain[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: between})
	return err
}

// refusedOnWindows is what Windows says when nothing listens. There, syscall.ECONNREFUSED is a
// number that only Go knows. No other system has an error with this one.
const refusedOnWindows = syscall.Errno(10061)

// networkProblem never repeats the text of the error.
func networkProblem(err error) *problem {
	var untrusted *tls.CertificateVerificationError
	var timeout net.Error
	switch {
	case errors.Is(err, errNotLoopback):
		return &problem{title: "the target is not on this computer", global: true,
			reason: "the address of Loopback leads to one that is not a loopback address; nothing was sent to it"}
	case errors.As(err, &untrusted):
		return &problem{title: "the certificate of the target is not trusted", global: true,
			reason: "for a certificate of your own, use WithCertificate"}
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &timeout) && timeout.Timeout():
		return &problem{title: "the target did not answer in time", reason: "a request may take ten seconds"}
	case errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, refusedOnWindows):
		return &problem{title: "nothing listens on the address of the target", global: true, reason: "start the application first"}
	}
	return &problem{title: "the target gave no complete answer", reason: "the connection failed; the application may have crashed on this request"}
}
