package guard_test

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/doc"
	"go/parser"
	"go/token"
	"io"
	"maps"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/synt0x-lab/gohardenx/guard"
)

const policy = "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'"

func ok(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "reached") }

func around(t testing.TB, h http.Handler, b guard.Basics) http.Handler {
	t.Helper()
	g, err := guard.WithoutRules(h, b)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func send(h http.Handler, method, target, body string, header ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	for i := 0; i < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

// fromOutside is what a browser adds to a request that another site makes.
var fromOutside = []string{"Origin", "https://evil.example", "Sec-Fetch-Site", "cross-site"}

func reason(defence, route string) guard.Off {
	return guard.Off{Defence: defence, Route: route, Reason: "a test"}
}

func TestHeaders(t *testing.T) {
	all := http.Header{
		"Content-Security-Policy": {policy}, "X-Content-Type-Options": {"nosniff"}, "X-Frame-Options": {"DENY"},
		"Referrer-Policy": {"same-origin"}, "Cache-Control": {"no-store"},
	}
	with := func(change func(http.Header)) http.Header {
		h := all.Clone()
		change(h)
		return h
	}
	onlyCache, onlyHeaders := http.Header{"Cache-Control": {"no-store"}}, with(func(h http.Header) { h.Del("Cache-Control") })
	bare := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }
	for name, c := range map[string]struct {
		basics guard.Basics
		app    http.HandlerFunc
		want   http.Header
	}{
		"the defaults": {want: all},
		"an own policy": {basics: guard.Basics{CSP: "default-src 'self'; img-src *"},
			want: with(func(h http.Header) { h.Set("Content-Security-Policy", "default-src 'self'; img-src *") })},
		"HSTS": {basics: guard.Basics{HSTS: 365 * 24 * time.Hour},
			want: with(func(h http.Header) { h.Set("Strict-Transport-Security", "max-age=31536000") })},
		"the handler has the last word": {app: func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "public, max-age=3600")
			w.Header().Set("Content-Security-Policy", "script-src 'nonce-a'")
			w.Header().Del("Referrer-Policy")
			bare(w, r)
		}, want: with(func(h http.Header) {
			h.Set("Cache-Control", "public, max-age=3600")
			h.Set("Content-Security-Policy", "script-src 'nonce-a'")
			h.Del("Referrer-Policy")
		})},
		"no headers":             {basics: guard.Basics{Off: []guard.Off{reason("headers", "")}}, want: onlyCache},
		"no cache":               {basics: guard.Basics{Off: []guard.Off{reason("cache", "")}}, want: onlyHeaders},
		"no headers here":        {basics: guard.Basics{HSTS: time.Hour, Off: []guard.Off{reason("headers", "GET /a")}}, want: onlyCache},
		"no cache here":          {basics: guard.Basics{Off: []guard.Off{reason("cache", "GET /a")}}, want: onlyHeaders},
		"no headers on another":  {basics: guard.Basics{Off: []guard.Off{reason("headers", "GET /b"), reason("cache", "POST /a")}}, want: all},
		"other defences are off": {basics: guard.Basics{Off: []guard.Off{reason("csrf", ""), reason("body", "")}}, want: all},
	} {
		if c.app == nil {
			c.app = bare
		}
		if got := send(around(t, c.app, c.basics), "GET", "/a", "").Header(); !maps.EqualFunc(got, c.want, slices.Equal) {
			t.Errorf("%s:\ngot  %v\nwant %v", name, got, c.want)
		}
	}
}

// Known limit: a handler that adds its headers cannot replace those of the guard, so the answer has both.
func TestHeadersOfAProxy(t *testing.T) {
	const own = "default-src *"
	inside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Security-Policy", own)
		w.Header().Set("Cache-Control", "public")
	}))
	defer inside.Close()
	address, err := url.Parse(inside.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) { r.SetURL(address) }}
	for name, c := range map[string]struct {
		basics          guard.Basics
		policies, cache []string
	}{
		"both":           {guard.Basics{}, []string{policy, own}, []string{"no-store", "public"}},
		"the same":       {guard.Basics{CSP: own}, []string{own, own}, []string{"no-store", "public"}},
		"only the proxy": {guard.Basics{Off: []guard.Off{reason("headers", "GET /a"), reason("cache", "GET /a")}}, []string{own}, []string{"public"}},
	} {
		got := send(around(t, proxy, c.basics), "GET", "/a", "").Header()
		if !slices.Equal(got["Content-Security-Policy"], c.policies) || !slices.Equal(got["Cache-Control"], c.cache) {
			t.Errorf("%s: got %q and %q", name, got["Content-Security-Policy"], got["Cache-Control"])
		}
	}
}

// The answers of the router and of the defences need the headers too.
func TestHeadersOnErrors(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /a", ok)
	mux.HandleFunc("POST /a", ok)
	mux.HandleFunc("GET /files/", ok)
	h := around(t, mux, guard.Basics{MaxBody: 3})
	for _, c := range []struct {
		method, target, body string
		header               []string
		status               int
	}{
		{"GET", "/none", "", nil, 404},
		{"DELETE", "/a", "", nil, 405},
		{"GET", "//a", "", nil, 0}, // a redirect, whose number depends on the version of Go
		{"GET", "/files", "", nil, 0},
		{"POST", "/a", "", fromOutside, 403},
		{"POST", "/a", "four", nil, 413},
	} {
		rec := send(h, c.method, c.target, c.body, c.header...)
		if c.status != 0 && rec.Code != c.status || c.status == 0 && rec.Header().Get("Location") == "" {
			t.Errorf("%s %s: got %d", c.method, c.target, rec.Code)
		}
		if got := rec.Header(); got.Get("Content-Security-Policy") != policy || got.Get("X-Content-Type-Options") != "nosniff" ||
			got.Get("X-Frame-Options") != "DENY" || got.Get("Referrer-Policy") != "same-origin" || got.Get("Cache-Control") != "no-store" {
			t.Errorf("%s %s: got the headers %v", c.method, c.target, got)
		}
	}
}

func TestOtherSites(t *testing.T) {
	h := around(t, http.HandlerFunc(ok), guard.Basics{})
	for _, c := range []struct {
		name, method string
		header       []string
		status       int
	}{
		{"another site", "POST", fromOutside, 403},
		{"another subdomain", "POST", []string{"Origin", "https://blog.example.com", "Sec-Fetch-Site", "same-site"}, 403},
		{"only Origin", "POST", []string{"Origin", "https://evil.example"}, 403},
		{"a sandbox", "POST", []string{"Origin", "null"}, 403},
		{"another port", "POST", []string{"Origin", "http://example.com:8080", "Sec-Fetch-Site", "same-site"}, 403},
		{"another port, only Origin", "POST", []string{"Origin", "http://example.com:8080"}, 403},
		{"another scheme", "POST", []string{"Origin", "https://example.com", "Sec-Fetch-Site", "cross-site"}, 403},
		{"another scheme, only Origin", "POST", []string{"Origin", "https://example.com"}, 200}, // as documented
		{"other methods", "DELETE", fromOutside, 403},
		{"an own method", "ARCHIVE", fromOutside, 403},
		{"the same site", "POST", []string{"Origin", "http://example.com", "Sec-Fetch-Site", "same-origin"}, 200},
		{"the same site, without Sec-Fetch-Site", "POST", []string{"Origin", "http://example.com"}, 200},
		{"typed by the user", "POST", []string{"Sec-Fetch-Site", "none"}, 200},
		{"a link", "GET", fromOutside, 200},
		{"HEAD", "HEAD", fromOutside, 200},
		{"OPTIONS", "OPTIONS", fromOutside, 200},
	} {
		rec := send(h, c.method, "/a", "", c.header...)
		if rec.Code != c.status || strings.Contains(rec.Body.String(), "reached") != (c.status == 200) {
			t.Errorf("%s: got %d %q, want %d", c.name, rec.Code, rec.Body, c.status)
		}
	}
}

// Known limit: without both headers, nothing tells that a browser sent the request.
func TestOldBrowser(t *testing.T) {
	h := around(t, http.HandlerFunc(ok), guard.Basics{})
	if rec := send(h, "POST", "/a", "text=x", "Referer", "https://evil.example/", "Content-Type", "application/x-www-form-urlencoded"); rec.Code != 200 {
		t.Errorf("got %d: the documentation says that such a request passes", rec.Code)
	}
}

// Known limit: a WebSocket begins with a GET.
func TestWebSocketPasses(t *testing.T) {
	srv := httptest.NewServer(around(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Errorf("the application cannot take the connection over: %v", err)
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	}), guard.Basics{}))
	defer srv.Close()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_, _ = fmt.Fprintf(conn, "GET /live HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"+
		"Origin: https://evil.example\r\nSec-Fetch-Site: cross-site\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n\r\n", srv.Listener.Addr())
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusSwitchingProtocols {
		t.Errorf("got %d: the documentation says that such a request passes", res.StatusCode)
	}
}

// The way out of the standard library, AddInsecureBypassPattern, also opens a more exact route.
func TestOffIsNarrow(t *testing.T) {
	mux := http.NewServeMux()
	for _, p := range []string{"POST /webhooks/stripe", "POST /webhooks/{name}", "POST /webhooks/stripe/keys", "PUT /webhooks/stripe", "POST /"} {
		mux.HandleFunc(p, ok)
	}
	h := around(t, mux, guard.Basics{Off: []guard.Off{reason("csrf", "POST /webhooks/stripe")}})
	for target, status := range map[string]int{
		"POST /webhooks/stripe": 200, "POST /webhooks/stripe?a=1": 200,
		"POST /webhooks/other": 403, "POST /webhooks/stripe/keys": 403, "POST /webhooks/stripe/": 403, "POST /webhooks/Stripe": 403,
		"POST /webhooks": 403, "POST //webhooks/stripe": 403, "POST /x/../webhooks/stripe": 403, "PUT /webhooks/stripe": 403, "POST /": 403,
	} {
		method, address, _ := strings.Cut(target, " ")
		if rec := send(h, method, address, "", fromOutside...); rec.Code != status {
			t.Errorf("%s: got %d, want %d", target, rec.Code, status)
		}
	}
}

// One defence that is off on a route leaves the others there.
func TestOffIsOneDefence(t *testing.T) {
	for _, off := range []string{"headers", "cache", "csrf", "body"} {
		h := around(t, http.HandlerFunc(ok), guard.Basics{MaxBody: 1, Off: []guard.Off{reason(off, "POST /a")}})
		site, large := send(h, "POST", "/a", "", fromOutside...), send(h, "POST", "/a", "xx")
		for defence, works := range map[string]bool{
			"headers": site.Header().Get("X-Frame-Options") == "DENY", "cache": site.Header().Get("Cache-Control") == "no-store",
			"csrf": site.Code == 403, "body": large.Code == 413,
		} {
			if works != (defence != off) {
				t.Errorf("%s is off, and %s works: %v", off, defence, works)
			}
		}
	}
}

// For these, r.URL.Path is the address of the exception, or nearly. The router may serve another route.
func TestOffEncodedPath(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /webhooks/stripe", ok)
	mux.HandleFunc("POST /{name}", ok)
	h := around(t, mux, guard.Basics{Off: []guard.Off{reason("csrf", "POST /webhooks/stripe")}})
	for _, address := range []string{"/webhooks%2Fstripe", "/webhooks%2fstripe", "/webhooks/%73tripe", "/%77ebhooks/stripe", "/webhooks/stripe%00", "/webhooks/stripe%2F"} {
		if rec := send(h, "POST", address, "", fromOutside...); rec.Code != 403 {
			t.Errorf("%s: got %d", address, rec.Code)
		}
	}
	// An address that needs an encoding is given as it is sent.
	h = around(t, http.HandlerFunc(ok), guard.Basics{Off: []guard.Off{reason("csrf", "POST /caf%C3%A9"), reason("csrf", "POST /a%2Fb")}})
	for address, status := range map[string]int{"/caf%C3%A9": 200, "/a%2Fb": 200, "/a/b": 403} {
		if rec := send(h, "POST", address, "", fromOutside...); rec.Code != status {
			t.Errorf("%s: got %d, want %d", address, rec.Code, status)
		}
	}
}

func FuzzOff(f *testing.F) {
	for _, target := range []string{"/webhooks/stripe", "/webhooks/stripe?a=b", "/webhooks%2Fstripe", "//webhooks/stripe", "/webhooks/./stripe",
		"/webhooks/stripe/", "/webhooks/stripe#a", "http://example.com/webhooks/stripe", "http:///webhooks/stripe", "http:/webhooks/stripe", "*", "/webhooks/stripe;a"} {
		f.Add("POST", target)
		f.Add("GET", target)
	}
	f.Add("post", "/webhooks/stripe")
	f.Add("PUT", "/webhooks/stripe")
	reached := ""
	mux := http.NewServeMux()
	for _, p := range []string{"POST /webhooks/stripe", "POST /webhooks/{name}", "/"} {
		mux.HandleFunc(p, func(http.ResponseWriter, *http.Request) { reached = p })
	}
	h := around(f, mux, guard.Basics{Off: []guard.Off{reason("csrf", "POST /webhooks/stripe")}})
	// A request can also name the scheme and the host in its first line.
	absolute := regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:(//[^/?]*)?`)
	f.Fuzz(func(t *testing.T, method, target string) {
		// The server of net/http reads a request like this.
		r, err := http.ReadRequest(bufio.NewReader(strings.NewReader(method + " " + target + " HTTP/1.1\r\nHost: example.com\r\nSec-Fetch-Site: cross-site\r\nOrigin: https://evil.example\r\n\r\n")))
		if err != nil {
			return
		}
		reached = ""
		h.ServeHTTP(httptest.NewRecorder(), r)
		if reached == "" || slices.Contains([]string{"GET", "HEAD", "OPTIONS"}, method) {
			return
		}
		sent, _, _ := strings.Cut(absolute.ReplaceAllString(target, ""), "?")
		if method != "POST" || sent != "/webhooks/stripe" || reached != "POST /webhooks/stripe" {
			t.Errorf("%q %q from another site reached %q", method, target, reached)
		}
	})
}

func TestLimitOnRoutes(t *testing.T) {
	h := around(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			t.Errorf("%s: %v", r.URL, err)
		}
		ok(w, r)
	}), guard.Basics{MaxBody: 4, MaxBodyOn: map[string]int64{
		"POST /projects/{id}/upload": 8, "POST /projects/small/upload": 2, "POST /a/{x}": 8, "POST /a/b/{x}": 8,
	}, Off: []guard.Off{reason("body", "POST /import"), reason("body", "POST /projects/big/upload")}})
	for route, most := range map[string]int{
		"POST /projects/7/upload": 8, "POST /projects/new/upload": 8, "POST /projects/a%2Fb/upload": 8, "POST /projects/7/upload?a=1": 8,
		"POST /projects/small/upload": 2, "POST /projects/small/upload/": 4, // more than on the route, as documented
		"PUT /projects/7/upload": 4, "POST /projects/7/upload/": 4, "POST /projects/7/uploads": 4, "POST /projects/7/x/upload": 4,
		"POST //projects/7/upload": 4, "POST /projects//upload": 4, "POST /x/../projects/7/upload": 4, "POST /other": 4,
		"POST /import": 1000, "POST /projects/big/upload": 1000, "PUT /import": 4,
	} {
		method, address, _ := strings.Cut(route, " ")
		if rec := send(h, method, address, strings.Repeat("x", most)); rec.Code != 200 {
			t.Errorf("%s: %d bytes got %d", route, most, rec.Code)
		}
		if most == 1000 {
			continue
		}
		if rec := send(h, method, address, strings.Repeat("x", most+1)); rec.Code != 413 {
			t.Errorf("%s: %d bytes got %d", route, most+1, rec.Code)
		}
	}
}

// plain hides the length of a body, so that the client sends it in chunks.
type plain struct{ io.Reader }

func TestLargeBody(t *testing.T) {
	var reached bool
	var readErr error
	var form string
	mux := http.NewServeMux()
	mux.HandleFunc("POST /read", func(_ http.ResponseWriter, r *http.Request) {
		reached = true
		_, readErr = io.Copy(io.Discard, r.Body)
	})
	mux.HandleFunc("POST /form", func(_ http.ResponseWriter, r *http.Request) {
		reached = true
		form, readErr = r.PostFormValue("text"), r.ParseForm()
	})
	srv := httptest.NewServer(around(t, mux, guard.Basics{MaxBodyOn: map[string]int64{"POST /read": 2 << 20}}))
	defer srv.Close()
	post := func(address string, body io.Reader) int {
		t.Helper()
		reached, readErr = false, nil
		res, err := srv.Client().Post(srv.URL+address, "application/x-www-form-urlencoded", body)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		return res.StatusCode
	}
	of := func(size int) *bytes.Reader { return bytes.NewReader(bytes.Repeat([]byte("x"), size)) }
	var tooLarge *http.MaxBytesError

	if status := post("/read", of(2<<20)); status != 200 || !reached || readErr != nil {
		t.Errorf("as large as allowed: got %d, %v, %v", status, reached, readErr)
	}
	if status := post("/read", of(2<<20+1)); status != 413 || reached {
		t.Errorf("too large: got %d, reached %v", status, reached)
	}
	if status := post("/read", plain{of(2 << 20)}); status != 200 || !reached || readErr != nil {
		t.Errorf("as large as allowed, in chunks: got %d, %v, %v", status, reached, readErr)
	}
	if post("/read", plain{of(2<<20 + 1)}); !reached || !errors.As(readErr, &tooLarge) || tooLarge.Limit != 2<<20 {
		t.Errorf("too large, in chunks: reached %v, %v", reached, readErr)
	}

	// The default is 1 MiB. PostFormValue hides the error, as the documentation says.
	text := func(size int) string { return "text=" + strings.Repeat("x", size-len("text=")) }
	if status := post("/form", strings.NewReader(text(1<<20))); status != 200 || len(form) != 1<<20-5 {
		t.Errorf("1 MiB: got %d and %d bytes", status, len(form))
	}
	if status := post("/form", strings.NewReader(text(1<<20+1))); status != 413 || reached {
		t.Errorf("more than 1 MiB: got %d, reached %v", status, reached)
	}
	if post("/form", plain{strings.NewReader(text(1<<20 + 1))}); !reached || form != "" {
		t.Errorf("more than 1 MiB in chunks: reached %v, %d bytes", reached, len(form))
	}
}

// Requests that a program builds can have no body at all. A log in front reads r.Pattern afterwards.
func TestRequestStaysTheSame(t *testing.T) {
	mux := http.NewServeMux()
	var body io.ReadCloser
	mux.HandleFunc("/a/{id}", func(_ http.ResponseWriter, r *http.Request) { body = r.Body })
	h := around(t, mux, guard.Basics{})
	for _, before := range []io.ReadCloser{nil, http.NoBody, io.NopCloser(strings.NewReader("x"))} {
		r := httptest.NewRequest("POST", "/a/1", nil)
		r.Body = before
		h.ServeHTTP(httptest.NewRecorder(), r)
		if r.Pattern != "/a/{id}" || r.PathValue("id") != "1" {
			t.Errorf("the pattern is %q", r.Pattern)
		}
		if (before == nil || before == http.NoBody) && body != before {
			t.Errorf("%v has become %v", before, body)
		}
	}
}

func TestRefuse(t *testing.T) {
	var got []int
	h := around(t, http.HandlerFunc(ok), guard.Basics{MaxBody: 1, Refuse: func(w http.ResponseWriter, r *http.Request, status int) {
		got = append(got, status)
		w.WriteHeader(status)
		_, _ = io.WriteString(w, "own text for "+r.URL.Path)
	}})
	for _, rec := range []*httptest.ResponseRecorder{send(h, "POST", "/a", "", fromOutside...), send(h, "POST", "/a", "xx")} {
		if rec.Body.String() != "own text for /a" || rec.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("got %d %q", rec.Code, rec.Body)
		}
	}
	if !slices.Equal(got, []int{403, 413}) {
		t.Errorf("got %v", got)
	}
}

// Another site must not learn from the answer whether its body was too large.
func TestFirstTheSite(t *testing.T) {
	if rec := send(around(t, http.HandlerFunc(ok), guard.Basics{MaxBody: 1}), "POST", "/a", "xx", fromOutside...); rec.Code != 403 {
		t.Errorf("got %d", rec.Code)
	}
}

func TestCookie(t *testing.T) {
	const flags = "; HttpOnly; Secure; SameSite=Lax"
	for life, want := range map[time.Duration]string{
		12 * time.Hour:          "__Host-session=abc; Path=/; Max-Age=43200" + flags,
		1500 * time.Millisecond: "__Host-session=abc; Path=/; Max-Age=1" + flags,
		time.Millisecond:        "__Host-session=abc; Path=/; Max-Age=1" + flags, // not a cookie without an end
		0:                       "__Host-session=abc; Path=/" + flags,
		-time.Millisecond:       "__Host-session=abc; Path=/; Max-Age=0" + flags, // delete it
		math.MaxInt64:           "__Host-session=abc; Path=/; Max-Age=2147483647" + flags,
	} {
		if got := guard.Cookie("__Host-session", "abc", life).String(); got != want {
			t.Errorf("%v:\ngot  %s\nwant %s", life, got, want)
		}
	}
}

func TestStartErrors(t *testing.T) {
	app := http.HandlerFunc(ok)
	h, err := guard.WithoutRules(nil, guard.Basics{
		CSP: "default-src 'self', script-src 'self'", HSTS: -1, MaxBody: -1,
		MaxBodyOn: map[string]int64{"POST /a/{x}/c": 1, "POST /a/b/{y}": 1, "POST /up": 0, "POST /z/{rest...}": 1},
		Off: []guard.Off{
			{Defence: "csrf", Route: "POST /webhooks/{name}", Reason: "signed"},
			{Defence: "csrf", Route: "POST /webhooks/stripe", Reason: " "},
			{Defence: "crsf", Reason: "a typo"},
			{Defence: "owner", Route: "GET /a", Reason: "by hand"},
			{Defence: "link", Route: "GET /b", Reason: "by hand"},
		},
	})
	want := `guard: the application cannot start, 12 mistakes:
  there is no handler
  CSP: a comma begins a second policy; separate the parts with semicolons
  HSTS is negative
  MaxBody is negative
  MaxBodyOn "POST /a/{x}/c": it fits some of the same addresses as another route here, and neither is more exact
  MaxBodyOn "POST /up": the limit must be more than 0
  MaxBodyOn "POST /z/{rest...}": a placeholder must be like {id}, and stand for one part of the address
  Off "csrf" on "POST /webhooks/{name}": the address must be exact, without a placeholder
  Off "csrf" on "POST /webhooks/stripe": the Reason is missing
  Off "crsf": there is no such defence; there are headers, cache, host, csrf, body and time
  Off "owner" on "GET /a": WithoutRules checks no permissions, so there is nothing to switch off
  Off "link" on "GET /b": WithoutRules checks no permissions, so there is nothing to switch off`
	if h != nil || err == nil || err.Error() != want {
		t.Errorf("got %v, %v\nwant %s", h, err, want)
	}

	off := func(o ...guard.Off) guard.Basics { return guard.Basics{Off: o} }
	on := func(route string) guard.Basics { return guard.Basics{MaxBodyOn: map[string]int64{route: 1}} }
	for _, c := range []struct {
		basics guard.Basics
		want   string // empty: it starts
	}{
		{guard.Basics{CSP: "default-src 'self'; script-src 'nonce-abc' https://cdn.example/a.js 'unsafe-inline';"}, ""},
		{guard.Basics{CSP: " upgrade-insecure-requests ;\tDefault-Src\t'none' "}, ""},
		{guard.Basics{CSP: " ; "}, "CSP: it says nothing"},
		{guard.Basics{CSP: "default-src 'self'\nX-Evil: 1"}, `is not a directive with its values`},
		{guard.Basics{CSP: "default-src “self”"}, `is not a directive with its values`},
		{guard.Basics{CSP: "'self'"}, `CSP: "'self'" is not a directive with its values`},
		{guard.Basics{CSP: "script-src 'self'; Script-Src\t'none'"}, "CSP: script-src is there twice, and browsers read only the first one"},
		{guard.Basics{HSTS: time.Millisecond}, "HSTS is less than a second"},
		{guard.Basics{HSTS: time.Second, MaxBody: math.MaxInt64}, ""},

		{on("POST /projects/{id}/upload"), ""},
		{on("POST /caf%C3%A9/{id}"), ""},
		{on("/upload"), `MaxBodyOn "/upload": a route needs a method and an address, such as "POST /upload"`},
		{on("post /upload"), "a route needs a method"},
		{on("POST example.com/upload"), "a route needs a method"},
		{on("POST  /upload"), "a route needs a method"},
		{on("POST /upload/"), "the address must not end with a slash"},
		{on("POST /"), "the address must not end with a slash"},
		{on("POST /{$}"), "a placeholder must be like {id}"},
		{on("POST /a-{id}"), "a placeholder must be like {id}"},
		{on("POST /{}"), "a placeholder must be like {id}"},
		{on("POST /{id}/{id}"), "this is not a pattern of http.ServeMux"},
		{on("POST /a/../b"), "the address must have no empty part, and no . or .."},
		{on("POST /café"), "write the address as a browser sends it: /caf%C3%A9"},
		{guard.Basics{MaxBodyOn: map[string]int64{"POST /up": -1}}, "the limit must be more than 0"},

		{off(reason("csrf", "POST /webhooks/stripe"), reason("csrf", "PUT /webhooks/stripe"), reason("body", "")), ""},
		{off(reason("csrf", "")), ""},
		{off(reason("", "")), `Off "": there is no such defence`},
		{off(reason("Headers", "")), "there is no such defence"},
		{off(reason("roles", "GET /a")), "WithoutRules checks no permissions"},
		{off(reason("sign-in", "GET /a")), "WithoutRules checks no permissions"},
		{off(guard.Off{Defence: "csrf"}), `Off "csrf": the Reason is missing`},
		{off(reason("csrf", "/webhooks/stripe")), "a route needs a method and an address"},
		{off(reason("csrf", "POST /webhooks/")), "the address must not end with a slash"},
		{off(reason("csrf", "POST /webhooks/{path...}")), "the address must be exact, without a placeholder"},
		{off(reason("csrf", "POST /webhooks/{$}")), "the address must be exact, without a placeholder"},
		{off(reason("cache", "GET /a?b=c")), "the address must have no query"},
		{off(reason("cache", "GET /a b")), "write the address as a browser sends it: /a%20b"},
		{off(reason("cache", "GET /a%zz")), "the address is not valid"},
		{off(reason("cache", "GET //a")), "the address must have no empty part"},
		{off(reason("csrf", "GET /a")), "the check lets every GET pass anyway"},
		{off(reason("csrf", "HEAD /a")), "the check lets every HEAD pass anyway"},
		{off(reason("csrf", "OPTIONS /a")), "the check lets every OPTIONS pass anyway"},
		{off(reason("host", "")), `Off "host": it needs a Route; to answer for every host, leave Hosts out`},
		{guard.Basics{Hosts: []string{"a.example"}, Off: []guard.Off{reason("host", "")}}, `Off "host": it needs a Route; to answer for every host, leave Hosts out`},
		{off(reason("host", "GET /healthz")), `Off "host" on "GET /healthz": Hosts is empty, so there is nothing to switch off`},
		{guard.Basics{Hosts: []string{"a.example"}, Off: []guard.Off{reason("host", "GET /healthz"), reason("host", "POST /healthz")}}, ""},
		{guard.Basics{Hosts: []string{"a.example"}, Off: []guard.Off{reason("host", "HEAD /healthz")}}, ""},
		{guard.Basics{Hosts: []string{"a.example"}, Off: []guard.Off{reason("host", "HEAD /healthz"), reason("host", "GET /healthz")}}, `Off "host" on "HEAD /healthz": the entry for GET is also valid for HEAD`},
		{guard.Basics{Hosts: []string{"a.example"}, Off: []guard.Off{reason("host", "GET /{id}")}}, "the address must be exact, without a placeholder"},
		{off(reason("csrf", "POST /a"), guard.Off{Defence: "csrf", Route: "POST /a", Reason: "again"}), "it is there twice"},
		{off(reason("csrf", "POST /a"), reason("csrf", "")), "it is switched off everywhere already"},
		{guard.Basics{MaxBodyOn: map[string]int64{"POST /a": 1}, Off: []guard.Off{reason("body", "POST /a")}}, "MaxBodyOn has a limit for the same route"},
		{guard.Basics{CSP: "default-src 'self'", Off: []guard.Off{reason("headers", "")}}, "CSP and HSTS have no effect"},
		{guard.Basics{HSTS: time.Hour, Off: []guard.Off{reason("headers", "")}}, "CSP and HSTS have no effect"},
		{guard.Basics{MaxBody: 1, Off: []guard.Off{reason("body", "")}}, "MaxBody and MaxBodyOn have no effect"},
		{guard.Basics{MaxBodyOn: map[string]int64{"POST /a": 1}, Off: []guard.Off{reason("body", "")}}, "MaxBody and MaxBodyOn have no effect"},
	} {
		h, err := guard.WithoutRules(app, c.basics)
		switch {
		case c.want == "":
			if h == nil || err != nil {
				t.Errorf("%+v: got %v", c.basics, err)
			}
		case h != nil || err == nil || !strings.HasPrefix(err.Error(), "guard: the application cannot start, 1 mistake:\n  ") || !strings.Contains(err.Error(), c.want):
			t.Errorf("%+v:\ngot  %v\nwant %s", c.basics, err, c.want)
		}
	}
}

// Whoever changes the Basics later must not change an application that runs.
func TestAtOnce(t *testing.T) {
	b := guard.Basics{MaxBodyOn: map[string]int64{"POST /large/{id}": 8}, Off: []guard.Off{reason("csrf", "POST /webhooks/stripe")}}
	b.MaxBody = 4
	h := around(t, http.HandlerFunc(ok), b)
	var wg sync.WaitGroup
	stop := make(chan bool)
	wg.Go(func() {
		for i := int64(0); ; i++ {
			select {
			case <-stop:
				return
			default:
				b.MaxBodyOn["POST /large/{id}"], b.MaxBodyOn["POST /other"] = i, i
				b.Off[0] = guard.Off{Defence: "headers", Route: strconv.FormatInt(i, 10)}
			}
		}
	})
	var senders sync.WaitGroup
	for range 8 {
		senders.Go(func() {
			for range 200 {
				for _, c := range []struct {
					address, body string
					header        []string
					status        int
				}{
					{"/large/1", "12345678", nil, 200}, {"/large/1", "123456789", nil, 413}, {"/other", "12345", nil, 413},
					{"/webhooks/stripe", "", fromOutside, 200}, {"/other", "", fromOutside, 403},
				} {
					if rec := send(h, "POST", c.address, c.body, c.header...); rec.Code != c.status || rec.Header().Get("X-Frame-Options") != "DENY" {
						t.Errorf("%+v: got %d", c, rec.Code)
						return
					}
				}
			}
		})
	}
	senders.Wait()
	close(stop)
	wg.Wait()
}

func sources(t *testing.T) (*token.FileSet, []*ast.File) {
	t.Helper()
	set := token.NewFileSet()
	var out []*ast.File
	for _, dir := range []string{".", "../internal/seam"} {
		names, err := filepath.Glob(dir + "/*.go")
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range names {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			f, err := parser.ParseFile(set, name, nil, parser.ParseComments)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, f)
		}
	}
	if len(out) < 3 {
		t.Fatalf("found only %d files", len(out))
	}
	return set, out
}

// It is part of the real program, so it must not bring the attacks or testing into it. The core has no
// dependency.
func TestImports(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}", ".").Output()
	if err != nil {
		t.Skipf("go list is not available: %v", err)
	}
	const core = "github.com/synt0x-lab/gohardenx/"
	want := []string{core + "access", core + "internal/seam", core + "route", core + "guard"}
	if got := strings.Fields(string(out)); !slices.Equal(got, want) {
		t.Errorf("guard needs %v, want only %v", got, want)
	}
	if out, _ = exec.Command("go", "list", "-deps", ".").Output(); slices.Contains(strings.Fields(string(out)), "testing") {
		t.Error("guard needs the package testing")
	}
}

// Nothing outside the code of the application can switch a defence off.
func TestNoSwitch(t *testing.T) {
	allowed := []string{"cmp", "context", "errors", "fmt", "log/slog", "maps", "math", "net/http", "net/netip", "net/url", "path", "regexp", "slices", "strconv", "strings", "sync", "time",
		"github.com/synt0x-lab/gohardenx/access", "github.com/synt0x-lab/gohardenx/internal/seam", "github.com/synt0x-lab/gohardenx/route"}
	set, files := sources(t)
	for _, f := range files {
		for _, i := range f.Imports {
			if name, _ := strconv.Unquote(i.Path.Value); !slices.Contains(allowed, name) {
				t.Errorf("%s imports %s: can it switch something off, from the environment for example?", set.Position(i.Pos()), name)
			}
		}
		for _, group := range f.Comments {
			for _, c := range group.List {
				if strings.HasPrefix(c.Text, "//go:") {
					t.Errorf("%s has %s", set.Position(c.Pos()), c.Text)
				}
			}
		}
	}
}

func TestExportedNames(t *testing.T) {
	set, files := sources(t)
	pkg, err := doc.NewFromFiles(set, slices.DeleteFunc(files, func(f *ast.File) bool { return f.Name.Name != "guard" }), "guard")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	funcs := func(prefix string, list []*doc.Func) {
		for _, f := range list {
			got = append(got, prefix+f.Name)
		}
	}
	values := func(list []*doc.Value) {
		for _, v := range list {
			got = append(got, v.Names...)
		}
	}
	funcs("", pkg.Funcs)
	values(pkg.Consts)
	values(pkg.Vars)
	for _, typ := range pkg.Types {
		got = append(got, typ.Name)
		funcs("", typ.Funcs)
		funcs(typ.Name+".", typ.Methods)
		values(typ.Consts)
		values(typ.Vars)
		if s, ok := typ.Decl.Specs[0].(*ast.TypeSpec).Type.(*ast.StructType); ok {
			for _, field := range s.Fields.List {
				for _, name := range field.Names {
					got = append(got, typ.Name+"."+name.Name)
				}
			}
		}
	}
	slices.Sort(got)
	want := []string{"Basics", "Basics.CSP", "Basics.HSTS", "Basics.Hosts", "Basics.MaxBody", "Basics.MaxBodyOn", "Basics.Off", "Basics.Refuse", "Basics.TimeOn", "Basics.TrustedOrigins",
		"Config", "Config.Basics", "Config.Limited", "Config.Log", "Config.Owns", "Config.Roles", "Config.Rules", "Config.User",
		"Cookie", "LocalPath", "Off", "Off.Defence", "Off.Reason", "Off.Route", "Owns", "Server", "User", "User.ID", "User.Roles", "UserOf", "WithRules", "WithoutRules"}
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func BenchmarkWithoutRules(b *testing.B) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /a", func(http.ResponseWriter, *http.Request) {})
	for name, h := range map[string]http.Handler{"alone": mux, "guarded": around(b, mux, guard.Basics{})} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			r := httptest.NewRequest("GET", "/a", nil)
			for b.Loop() {
				h.ServeHTTP(httptest.NewRecorder(), r)
			}
		})
	}
}
