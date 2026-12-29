package guard_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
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

var ownHosts = []string{"app.example.com", "Localhost", "127.0.0.1", "[::1]", "[2001:DB8:0:0:0:0:0:1]", "xn--mnchen-3ya.example", "my_app.example."}

// hostTable says for each host whether it is one of ownHosts.
var hostTable = map[string]bool{
	"app.example.com": true, "app.example.com:80": true, "app.example.com:8443": true, "app.example.com:": true, "APP.Example.COM": true, "app.example.com.": true, "app.example.com.:8443": true,
	"localhost": true, "LOCALHOST:5173": true, "127.0.0.1": true, "127.0.0.1:8080": true, "my_app.example": true, "MY_APP.example.:1": true,
	"[::1]": true, "[::1]:8080": true, "[0:0:0:0:0:0:0:1]": true, "[0000::0001]:80": true, "[2001:db8::1]": true, "[2001:DB8::0001]": true, "xn--mnchen-3ya.example": true, "XN--Mnchen-3ya.example": true,

	"evil.example": false, "example.com": false, "www.app.example.com": false, "app.example.com.evil.example": false, "evilapp.example.com": false, "app.example.co": false, "pp.example.com": false,
	"app-example.com": false, "app.example.com..": false, ".app.example.com": false, "app.example.com:abc": false, "app.example.com:80:80": false, "app.example.com:-1": false, "app.example.com:8 0": false,
	"evil.example:app.example.com": false, "app.example.com,evil.example": false, "evil.example,app.example.com": false, "app.example.com evil.example": false, " app.example.com": false,
	"anna@app.example.com": false, "app.example.com@evil.example": false, "app.example.com/": false, "app.example.com?": false, "app.example.com#": false, "*": false, "*.example.com": false,
	"localhost.evil.example": false, "evil.localhost": false, "127.0.0.2": false, "127.1": false, "2130706433": false, "0x7f.0.0.1": false, "127.0.0.01": false, "0.0.0.0": false,
	"[::2]": false, "::1": false, "[::1": false, "::1]": false, "[[::1]]": false, "[::1].": false, "[::1.]": false, "[::1]x": false, "[::1%25eth0]": false, "[::ffff:127.0.0.1]": false, "[127.0.0.1]": false, "[localhost]": false, "[]": false, "[]:80": false,
	"": false, ".": false, ":": false, ":80": false, "münchen.example": false, "app.example.com\x00": false, "app%2eexample.com": false,
	"\u212aiosk.example": false, "loca\u017fhost": false, // letters that become others in lower case
}

// Whatever refuses the host, nobody behind it is asked.
func TestHosts(t *testing.T) {
	quiet(t)
	hs := bothWays(t, guard.Basics{Hosts: ownHosts})
	a := newApp(access.Rules{"GET /a": access.Public, "POST /a": access.Public}, "/a")
	clear(a.config.Owns)
	a.config.Basics.Hosts = ownHosts
	hs["WithRules, a route for every method"] = a.start(t)
	for name, h := range hs {
		for host, own := range hostTable {
			for _, method := range []string{"GET", "HEAD", "POST", "DELETE", "OPTIONS", "PUT"} {
				if name == "WithRules" && method != "POST" && method != "DELETE" {
					continue // ServeMux answers with 405
				}
				r := httptest.NewRequest(method, "/a", nil)
				r.Host = host
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, r)
				reached := strings.Contains(rec.Body.String(), "reached")
				if refused := rec.Code == http.StatusMisdirectedRequest; refused == own || reached && !own {
					t.Errorf("%s, %s for %q: got %d %q", name, method, host, rec.Code, rec.Body)
				}
				if own {
					continue
				}
				if got := rec.Body.String(); got != "Misdirected Request\n" || rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Content-Security-Policy") != policy ||
					rec.Header().Get("X-Frame-Options") != "DENY" || rec.Header().Get("Referrer-Policy") != "same-origin" || rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("Allow") != "" {
					t.Errorf("%s, %s for %q: got %q with %v", name, method, host, got, rec.Header())
				}
			}
		}
	}
	// Without a list, every host is answered.
	for name, h := range bothWays(t, guard.Basics{Hosts: []string{}}) {
		for host := range hostTable {
			r := httptest.NewRequest("POST", "/a", nil)
			r.Host = host
			rec := httptest.NewRecorder()
			if h.ServeHTTP(rec, r); rec.Code != 200 {
				t.Errorf("%s, without Hosts, %q: got %d", name, host, rec.Code)
			}
		}
	}
}

// counted is an application that counts who was asked, behind WithRules or WithoutRules.
type counted struct{ handler, user, owns atomic.Int64 }

func (c *counted) both(t *testing.T, b guard.Basics) map[string]http.Handler {
	t.Helper()
	a := newApp(access.Rules{"GET /notes/{id}": access.Owner("note"), "POST /notes/{id}": access.Owner("note"), "GET /healthz": access.Public})
	page := func(w http.ResponseWriter, r *http.Request) {
		c.handler.Add(1)
		_, _ = io.WriteString(w, "reached by "+r.Host)
	}
	for _, p := range []string{"GET /notes/{id}", "POST /notes/{id}", "GET /healthz"} {
		a.mux.HandleFunc(p, page)
	}
	a.config.Basics, a.config.Log = b, slog.New(slog.DiscardHandler)
	a.config.User = func(*http.Request) (guard.User, error) { c.user.Add(1); return guard.User{ID: "anna"}, nil }
	a.config.Owns["note"] = func(context.Context, guard.User, map[string]string) (bool, error) { c.owns.Add(1); return true, nil }
	return map[string]http.Handler{"WithRules": a.start(t), "WithoutRules": around(t, http.HandlerFunc(page), b)}
}

func (c *counted) asked() [3]int64 {
	return [3]int64{c.handler.Swap(0), c.user.Swap(0), c.owns.Swap(0)}
}

// quiet takes the place of the log of the program.
func quiet(t *testing.T) {
	before := slog.Default()
	t.Cleanup(func() { slog.SetDefault(before) })
	slog.SetDefault(slog.New(slog.DiscardHandler))
}

// A real server reads the request, byte by byte as a client sends it.
func TestHostsOnAServer(t *testing.T) {
	quiet(t)
	const server = 400 // the server refuses it, before any handler
	var c counted
	for name, h := range c.both(t, guard.Basics{Hosts: ownHosts}) {
		srv := httptest.NewServer(h)
		ask := func(text string) (int, http.Header, string) {
			t.Helper()
			conn, err := net.Dial("tcp", srv.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			if _, err := io.WriteString(conn, text); err != nil {
				t.Fatal(err)
			}
			res, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatalf("%s, %q: %v", name, text, err)
			}
			defer func() { _ = res.Body.Close() }()
			body, _ := io.ReadAll(res.Body)
			return res.StatusCode, res.Header, string(body)
		}
		check := func(text string, want ...int) {
			t.Helper()
			status, header, body := ask(text)
			if !slices.Contains(want, status) {
				t.Errorf("%s, %q: got %d, want %d", name, text, status, want)
			}
			asked := c.asked()
			if status == 200 {
				if asked[0] != 1 || name == "WithRules" && (asked[1] != 1 || asked[2] != 1) {
					t.Errorf("%s, %q: asked %v", name, text, asked)
				}
				return
			}
			if asked != [3]int64{} {
				t.Errorf("%s, %q: refused with %d, and handler, User and Owns were asked %v", name, text, status, asked)
			}
			if status == 421 && (body != "Misdirected Request\n" || header.Get("Cache-Control") != "no-store" || header.Get("X-Frame-Options") != "DENY") {
				t.Errorf("%s, %q: got %q with %v", name, text, body, header)
			}
		}
		for host, own := range hostTable {
			if strings.ContainsAny(host, "\x00") {
				continue
			}
			for _, version := range []string{"1.0", "1.1"} {
				text := fmt.Sprintf("GET /notes/1 HTTP/%s\r\nHost: %s\r\nConnection: close\r\n\r\n", version, host)
				if own || host == " app.example.com" { // space around the value does not belong to it
					check(text, 200)
				} else {
					check(text, 421, server)
				}
			}
		}
		for _, version := range []string{"1.0", "1.1"} {
			line := func(target string, hosts ...string) string {
				text := "GET " + target + " HTTP/" + version + "\r\nConnection: close\r\n"
				for _, h := range hosts {
					text += "Host: " + h + "\r\n"
				}
				return text + "\r\n"
			}
			// The first line is what counts, and also what the application gets.
			check(line("http://evil.example/notes/1", "app.example.com"), 421)
			check(line("http://evil.example:80/notes/1", "app.example.com"), 421)
			check(line("http://app.example.com/notes/1", "evil.example"), 200)
			check(line("http://APP.example.com:8080/notes/1", "app.example.com"), 200)
			check(line("http://app.example.com@evil.example/notes/1", "app.example.com"), 421, server)
			check(line("http://evil.example@app.example.com/notes/1", "app.example.com"), 200, 421, server)
			check(line("/notes/1", "app.example.com", "evil.example"), server)
			check(line("/notes/1", "evil.example", "app.example.com"), server)
			check(line("/notes/1", ""), 421)
			check(line("http:///notes/1", "app.example.com"), 200, 421, server)
			for _, header := range []string{"X-Forwarded-Host: app.example.com", "Forwarded: host=app.example.com", "X-Host: app.example.com"} {
				check(strings.Replace(line("/notes/1", "evil.example"), "Connection", header+"\r\nConnection", 1), 421)
			}
			check(strings.Replace(line("/notes/1", "app.example.com"), "Connection", "X-Forwarded-Host: evil.example\r\nConnection", 1), 200)
		}
		check("GET /notes/1 HTTP/1.0\r\n\r\n", 421) // no Host at all
		check("GET /notes/1 HTTP/1.1\r\n\r\n", server)
		srv.Close()
	}
}

// With HTTP/2, the host is in :authority.
func TestHostsWithHTTP2(t *testing.T) {
	quiet(t)
	var c counted
	for name, h := range c.both(t, guard.Basics{Hosts: ownHosts}) {
		srv := httptest.NewUnstartedServer(h)
		srv.EnableHTTP2 = true
		srv.StartTLS()
		client := &http.Client{Transport: &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} // #nosec G402
		for host, own := range hostTable {
			if host == "" || strings.ContainsAny(host, "\x00 /?#@") || strings.ContainsFunc(host, func(c rune) bool { return c > 127 }) {
				continue // the client does not send it, or something else for it
			}
			for _, method := range []string{"GET", "HEAD", "POST"} {
				r, err := http.NewRequest(method, srv.URL+"/notes/1", nil)
				if err != nil {
					t.Fatal(err)
				}
				r.Host = host
				res, err := client.Do(r)
				if err != nil {
					if own {
						t.Errorf("%s, %q: %v", name, host, err)
					}
					continue // the client sees that it is no host
				}
				body, _ := io.ReadAll(res.Body)
				_ = res.Body.Close()
				asked := c.asked()
				if res.ProtoMajor != 2 || own != (res.StatusCode == 200) || own != (asked[0] == 1) || !own && (asked != [3]int64{} || res.StatusCode != 421 && res.StatusCode != 400 || strings.Contains(string(body), host)) {
					t.Errorf("%s, %s for %q: got %s %d %q, asked %v", name, method, host, res.Proto, res.StatusCode, body, asked)
				}
			}
		}
		client.CloseIdleConnections()
		srv.Close()
	}
}

// Headers first, then the host, the site, the size and the rule.
func TestHostIsBeforeTheSite(t *testing.T) {
	a := newApp(access.Rules{"POST /notes/{id}": access.Owner("note")}, "POST /notes/{id}")
	a.config.Basics = guard.Basics{Hosts: []string{"app.example.com"}, MaxBody: 1}
	h := a.start(t)
	w := around(t, http.HandlerFunc(ok), a.config.Basics)
	quiet(t)
	for _, c := range []struct {
		host, body string
		header     []string
		rules, not int
	}{
		{"evil.example", "xx", fromOutside, 421, 421}, {"app.example.com", "xx", fromOutside, 403, 403},
		{"evil.example", "xx", nil, 421, 421}, {"app.example.com", "xx", nil, 413, 413}, {"evil.example", "", nil, 421, 421}, {"app.example.com", "", nil, 401, 200},
	} {
		if rec := send(h, "POST", "http://"+c.host+"/notes/1", c.body, c.header...); rec.Code != c.rules {
			t.Errorf("WithRules, %+v: got %d", c, rec.Code)
		}
		if rec := send(w, "POST", "http://"+c.host+"/notes/1", c.body, c.header...); rec.Code != c.not {
			t.Errorf("WithoutRules, %+v: got %d", c, rec.Code)
		}
	}
	// ServeMux answers first where it knows no route. That has no data in it, and the headers are there.
	for target, want := range map[string]int{"GET http://evil.example/notes/1": 405, "GET http://evil.example/none": 404} {
		method, address, _ := strings.Cut(target, " ")
		if rec := send(h, method, address, ""); rec.Code != want || rec.Header().Get("X-Frame-Options") != "DENY" || strings.Contains(rec.Body.String(), "evil") {
			t.Errorf("%s: got %d with %v", target, rec.Code, rec.Header())
		}
	}
}

// The check is off only on its own route, and that for GET is also for HEAD.
func TestOffHost(t *testing.T) {
	quiet(t)
	var c counted
	for name, h := range c.both(t, guard.Basics{Hosts: []string{"app.example.com"}, Off: []guard.Off{reason("host", "GET /healthz")}}) {
		for target, want := range map[string]int{
			"GET /healthz": 200, "HEAD /healthz": 200, "GET /healthz?a=b": 200, "POST /healthz": 421, "OPTIONS /healthz": 421, "get /healthz": 421,
			"GET /notes/1": 421, "HEAD /notes/1": 421, "POST /notes/1": 421,
		} {
			method, address, _ := strings.Cut(target, " ")
			if name == "WithRules" && address == "/healthz" && want == 421 {
				want = 405 // of ServeMux
			}
			for _, host := range []string{"10.0.0.7:8080", "", "evil.example"} {
				r := httptest.NewRequest(method, address, nil)
				r.Host = host
				rec := httptest.NewRecorder()
				if h.ServeHTTP(rec, r); rec.Code != want || rec.Header().Get("X-Frame-Options") != "DENY" {
					t.Errorf("%s, %s for %q: got %d", name, target, host, rec.Code)
				}
			}
			if asked := c.asked(); want != 200 && asked != [3]int64{} {
				t.Errorf("%s, %s: asked %v", name, target, asked)
			}
		}
		// The other defences are still there.
		if name == "WithoutRules" {
			for _, address := range []string{"/healthz/", "/Healthz", "//healthz", "/healthz%2F", "/x/../healthz"} {
				if rec := send(h, "GET", address, ""); rec.Code != 421 {
					t.Errorf("%s: got %d", address, rec.Code)
				}
			}
		}
	}
	h := around(t, http.HandlerFunc(ok), guard.Basics{Hosts: []string{"app.example.com"}, MaxBody: 1, Off: []guard.Off{reason("host", "POST /hook"), reason("host", "HEAD /up")}})
	for _, one := range []struct {
		target, body string
		header       []string
		want         int
	}{{"POST /hook", "", nil, 200}, {"POST /hook", "", fromOutside, 403}, {"POST /hook", "xx", nil, 413}, {"GET /hook", "", nil, 421}, {"HEAD /up", "", nil, 200}, {"GET /up", "", nil, 421}} {
		method, address, _ := strings.Cut(one.target, " ")
		if rec := send(h, method, address, one.body, one.header...); rec.Code != one.want {
			t.Errorf("%+v: got %d", one, rec.Code)
		}
	}
	h = around(t, http.HandlerFunc(ok), guard.Basics{Hosts: []string{"app.example.com"}, Off: []guard.Off{reason("host", "GET /a%2Fb")}})
	for address, want := range map[string]int{"/a%2Fb": 200, "/a/b": 421} {
		if rec := send(h, "GET", address, ""); rec.Code != want {
			t.Errorf("%s: got %d", address, rec.Code)
		}
	}
	// With a rule of its own, HEAD is still the same page.
	a := newApp(access.Rules{"GET /healthz": access.Public, "HEAD /healthz": access.Public}, "/healthz")
	clear(a.config.Owns)
	a.config.Basics = guard.Basics{Hosts: []string{"app.example.com"}, Off: []guard.Off{reason("host", "GET /healthz")}}
	if rec := send(a.start(t), "HEAD", "/healthz", ""); rec.Code != 200 {
		t.Errorf("HEAD with a rule: got %d", rec.Code)
	}
}

func TestRefuseHost(t *testing.T) {
	quiet(t)
	for name, h := range bothWays(t, guard.Basics{Hosts: []string{"app.example.com"}, Refuse: func(w http.ResponseWriter, _ *http.Request, status int) {
		w.WriteHeader(status)
		_, _ = fmt.Fprint(w, "own page for ", status)
	}}) {
		if rec := send(h, "POST", "http://evil.example/a", ""); rec.Code != 421 || rec.Body.String() != "own page for 421" || rec.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: got %d %q", name, rec.Code, rec.Body)
		}
	}
}

func TestWrongHosts(t *testing.T) {
	const (
		only  = `write only the name, such as "app.example.com"`
		path  = "it has a scheme or a path; " + only
		port  = "the port makes no difference; " + only
		star  = `there are no patterns; name each host, such as "app.example.com"`
		six   = "write an IPv6 address in brackets, such as [::1]"
		ip    = "the IP address is not one that a browser sends"
		valid = "the name of the host is not valid"
		idn   = `write the name in the form that browsers send, which has only ASCII letters and a part that begins with "xn--"`
	)
	list := []string{"App.example.com", "[::1]"}
	want := "guard: the application cannot start, 42 mistakes:"
	for _, c := range [][2]string{
		{"", "it is empty; " + only}, {"*", star}, {"*.example.com", star}, {"app.example.com:*", star},
		{"https://app.example.com", path}, {"app.example.com/", path}, {"//app.example.com", path}, {"https://münchen.example", path},
		{"app.example.com:443", port}, {"app.example.com:", port}, {"localhost:8080", port}, {"127.0.0.1:80", port}, {"[::1]:8080", port}, {":80", port},
		{"::1", six}, {"2001:db8::1", six}, {"fe80::1%eth0", six},
		{"127.1", ip}, {"0x7f.0.0.1", ip}, {"127.0.0.256", ip}, {"[::ffff:127.0.0.1]", ip}, {"[fe80::1%25eth0]", ip}, {"[::1::]", ip},
		{"münchen.example", idn}, {"app.example.com。", idn},
		{"[localhost]", valid}, {"[127.0.0.1]", valid}, {"[]", valid}, {"[", valid}, {"[::1.]", valid}, {"[::1", ip}, {".", valid}, {".example.com", valid}, {"app..example.com", valid}, {"app.example.com..", valid},
		{" app.example.com", valid}, {"app.example.com\n", valid}, {"app.example.com, b.example.com", valid}, {"anna@app.example.com", valid}, {strings.Repeat("a", 64) + ".example", valid},
		// The same name twice does nothing, so one of the two may be a mistake for another name.
		{"App.example.com", "it is there twice"}, {"app.example.com.", `it is the same as "App.example.com"`},
	} {
		list = append(list, c[0])
		want += "\n  Hosts " + quoted(c[0]) + ": " + c[1]
	}
	h, err := guard.WithoutRules(http.HandlerFunc(ok), guard.Basics{Hosts: list})
	if h != nil || err == nil || err.Error() != want {
		t.Errorf("got %v\nwant %s", err, want)
	}
	for _, c := range [][3]string{
		{"[::1]", "[0:0:0:0:0:0:0:1]", `Hosts "[0:0:0:0:0:0:0:1]": it is the same as "[::1]"`}, {"app.example.com", "app.example.com", `Hosts "app.example.com": it is there twice`},
		{"app.example.com", "APP.example.com", `Hosts "APP.example.com": it is the same as "app.example.com"`}, {"a.example", "b.example", ""}, {"127.0.0.1", "localhost", ""},
	} {
		a := newApp(access.Rules{"GET /a": access.Public}, "GET /a")
		clear(a.config.Owns)
		a.config.Basics.Hosts = c[:2]
		h, err := guard.WithRules(&a.mux, a.config)
		if c[2] == "" && (h == nil || err != nil) || c[2] != "" && (h != nil || err == nil || err.Error() != "guard: the application cannot start, 1 mistake:\n  "+c[2]) {
			t.Errorf("%q: got %v", c, err)
		}
	}
}

// A route that names its host is only for that one.
func TestHostOfARoute(t *testing.T) {
	quiet(t)
	build := func(hosts ...string) (http.Handler, error) {
		a := newApp(access.Rules{"GET api.example.com/a": access.Public, "GET /a": access.Public, "GET old.example.com/up": access.Public}, "GET api.example.com/a", "GET /a", "GET old.example.com/up")
		clear(a.config.Owns)
		a.config.Basics = guard.Basics{Hosts: hosts, Off: []guard.Off{reason("host", "GET old.example.com/up")}}
		if len(hosts) == 0 {
			a.config.Basics.Off = nil
		}
		return guard.WithRules(&a.mux, a.config)
	}
	if _, err := build(); err != nil {
		t.Error(err)
	}
	if _, err := build("app.example.com"); err == nil || !strings.HasSuffix(err.Error(), "1 mistake:\n  GET api.example.com/a: Hosts does not have the host of this route, so nobody could open it") {
		t.Errorf("got %v", err)
	}
	for pattern, want := range map[string]int{"GET API.example.com/a": 0, "GET ::1/a": 200} { // a browser sends no capital letters
		a := newApp(access.Rules{pattern: access.Public}, pattern)
		clear(a.config.Owns)
		a.config.Basics.Hosts = []string{"api.example.com", "[::1]"}
		h, err := guard.WithRules(&a.mux, a.config)
		if (h == nil) != (want == 0) {
			t.Errorf("%s: got %v", pattern, err)
		} else if h != nil {
			if rec := send(h, "GET", "http://[::1]:80/a", ""); rec.Code != want {
				t.Errorf("%s: got %d", pattern, rec.Code)
			}
		}
	}
	h, err := build("app.example.com", "API.example.com")
	if err != nil {
		t.Fatal(err)
	}
	for address, want := range map[string]int{"http://api.example.com/a": 200, "http://app.example.com/a": 200, "http://evil.example/a": 421, "http://old.example.com/up": 200, "http://old.example.com/a": 421} {
		if rec := send(h, "GET", address, ""); rec.Code != want {
			t.Errorf("%s: got %d, want %d", address, rec.Code, want)
		}
	}
}

// The list belongs to the application, and guard must not change with it.
func TestHostsAreCopied(t *testing.T) {
	quiet(t)
	list := []string{"a.example"}
	h := around(t, http.HandlerFunc(ok), guard.Basics{Hosts: list})
	list[0] = "evil.example"
	if rec := send(h, "GET", "http://evil.example/", ""); rec.Code != 421 {
		t.Errorf("got %d", rec.Code)
	}
}

// Whoever forgets the name that a proxy sends finds it in the log.
func TestLogOfHosts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		before := slog.Default()
		defer slog.SetDefault(before)
		var log bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey {
				return slog.Attr{}
			}
			return a
		}}))
		const line = `level=WARN msg="guard: a request was refused, because Basics.Hosts does not have its host" host=`
		const more = `level=WARN msg="guard: requests for more hosts were refused, and the log does not show them before the next hour" shown=10` + "\n"
		ask := func(h http.Handler, host string) string {
			log.Reset()
			r := httptest.NewRequest("POST", "/a", nil)
			r.Host = host
			h.ServeHTTP(httptest.NewRecorder(), r)
			return log.String()
		}
		a := newApp(access.Rules{"POST /a": access.Public}, "POST /a")
		clear(a.config.Owns)
		a.config.Basics.Hosts, a.config.Log = []string{"app.example.com"}, logger
		hs := map[string]http.Handler{"WithRules": a.start(t), "WithoutRules": around(t, http.HandlerFunc(ok), a.config.Basics)}
		for name, h := range hs {
			if slog.SetDefault(slog.New(slog.DiscardHandler)); name == "WithoutRules" {
				slog.SetDefault(logger)
			}
			for range 2 { // the second round is in another hour
				for _, c := range [][2]string{
					{"app.example.com", ""}, {"backend:8080", line + "backend:8080\n"}, {"backend:8080", ""}, {"backend", line + "backend\n"}, {"", line + "\"\"\n"},
					{"a\r\nlevel=ERROR", line + "\"a??level=ERROR\"\n"}, {"\x1b[31mred\x00é", line + "?[31mred??\n"}, {strings.Repeat("x", 5000), line + strings.Repeat("x", 255) + "...\n"},
					{strings.Repeat("x", 6000), ""}, // it looks the same
				} {
					if got := ask(h, c[0]); got != c[1] {
						t.Errorf("%s, %.40q: got %q, want %q", name, c[0], got, c[1])
					}
				}
				for i := range 100 {
					want := map[int]string{0: line + "h0\n", 1: line + "h1\n", 2: line + "h2\n", 3: line + "h3\n", 4: more}[i]
					if got := ask(h, fmt.Sprint("h", i)); got != want {
						t.Errorf("%s, host %d: got %q, want %q", name, i, got, want)
					}
				}
				time.Sleep(time.Hour - time.Second)
				if got := ask(h, "late"); got != "" {
					t.Errorf("%s, before the hour is over: got %q", name, got)
				}
				time.Sleep(time.Second)
			}
		}
	})
}

func TestHostsAtOnce(t *testing.T) {
	var log lockedBuffer
	a := newApp(access.Rules{"GET /a": access.Public})
	a.mux.HandleFunc("GET /a", ok)
	clear(a.config.Owns)
	a.config.Basics.Hosts, a.config.Log = []string{"app.example.com"}, slog.New(slog.NewTextHandler(&log, nil))
	h := a.start(t)
	var all sync.WaitGroup
	for i := range 8 {
		all.Go(func() {
			for j := range 200 {
				if rec := send(h, "GET", "http://app.example.com/a", ""); rec.Code != 200 {
					t.Errorf("got %d", rec.Code)
				}
				if rec := send(h, "GET", fmt.Sprintf("http://h%d-%d.example/a", i, j), ""); rec.Code != 421 {
					t.Errorf("got %d", rec.Code)
				}
			}
		})
	}
	all.Wait()
	if n := strings.Count(log.String(), "\n"); n != 11 {
		t.Errorf("the log has %d lines", n)
	}
}

// What starts lets itself in, and only its other spellings.
func FuzzHost(f *testing.F) {
	for host := range hostTable {
		f.Add("app.example.com", host)
		f.Add(host, host)
		f.Add("[::1]", host)
	}
	slog.SetDefault(slog.New(slog.DiscardHandler))
	// The other way to say when two hosts are the same.
	plain := func(host string) string {
		host = strings.TrimRight(host, "0123456789")
		if h, ok := strings.CutSuffix(host, ":"); ok {
			host = h
		} else {
			host = ""
		}
		return host
	}
	f.Fuzz(func(t *testing.T, own, asked string) {
		h, err := guard.WithoutRules(http.HandlerFunc(ok), guard.Basics{Hosts: []string{own}})
		if err != nil {
			return
		}
		status := func(host string) int {
			r := httptest.NewRequest("GET", "/", nil)
			r.Host = host
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			return rec.Code
		}
		for _, host := range []string{own, own + ":80", strings.ToUpper(own), strings.TrimSuffix(own, ".") + ":65535"} {
			if status(host) != 200 {
				t.Errorf("%q does not let %q in", own, host)
			}
		}
		if own == "" || strings.ContainsAny(own, "*/@ ,") || strings.HasPrefix(own, ".") {
			t.Errorf("%q starts", own)
		}
		if status(asked) != 200 {
			return
		}
		a, b := asked, strings.ToLower(strings.TrimSuffix(own, "."))
		if name := plain(asked); name != "" && !strings.HasSuffix(asked, "]") {
			a = name
		}
		a = strings.ToLower(strings.TrimSuffix(a, "."))
		if x, y := net.ParseIP(strings.Trim(a, "[]")), net.ParseIP(strings.Trim(b, "[]")); x != nil && y != nil {
			if !x.Equal(y) || strings.HasPrefix(a, "[") != strings.HasPrefix(b, "[") {
				t.Errorf("%q lets %q in", own, asked)
			}
			return
		}
		if a != b {
			t.Errorf("%q lets %q in", own, asked)
		}
	})
}

func BenchmarkHosts(b *testing.B) {
	h := around(b, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), guard.Basics{Hosts: ownHosts})
	for _, host := range []string{"app.example.com", "App.example.com:8080", "[::1]:8080"} {
		b.Run(host, func(b *testing.B) {
			b.ReportAllocs()
			r := httptest.NewRequest("GET", "/a", nil)
			r.Host = host
			rec := httptest.NewRecorder()
			for b.Loop() {
				h.ServeHTTP(rec, r)
			}
			if rec.Code != 200 {
				b.Error(rec.Code)
			}
		})
	}
}
