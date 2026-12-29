package guard_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/guard"
)

// bothWays returns the same application behind WithoutRules and behind WithRules.
func bothWays(t testing.TB, b guard.Basics) map[string]http.Handler {
	t.Helper()
	a := newApp(access.Rules{"POST /a": access.Public, "DELETE /a": access.Public}, "POST /a", "DELETE /a")
	clear(a.config.Owns)
	a.config.Basics = b
	h, err := guard.WithRules(&a.mux, a.config)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]http.Handler{"WithoutRules": around(t, http.HandlerFunc(ok), b), "WithRules": h}
}

func TestTrustedOrigins(t *testing.T) {
	hs := bothWays(t, guard.Basics{TrustedOrigins: []string{"https://app.example.com", "http://localhost:5173", "http://127.0.0.1:5173", "http://[::1]:5173"}})
	for origin, trusted := range map[string]bool{
		"https://app.example.com": true, "http://localhost:5173": true, "http://127.0.0.1:5173": true, "http://[::1]:5173": true,

		"https://attacker.example.com": false, "https://example.com": false, "https://attacker.app.example.com": false,
		"https://app.example.com:8443": false, "http://app.example.com": false,
		"https://attackerapp.example.com": false, "https://app.example.com.attacker.example": false, "https://app.example.co": false,
		"https://APP.example.com": false, "https://app.example.com/": false, "https://app.example.com.": false, "https://app.example.com:443": false,
		"http://localhost": false, "http://localhost:5174": false, "https://localhost:5173": false, "http://attacker.localhost:5173": false,
		"http://127.0.0.1": false, "http://127.0.0.2:5173": false, "http://[::2]:5173": false, "http://[::1]": false,
		"null": false, "https://evil.example": false,
	} {
		for name, h := range hs {
			for _, fetch := range []string{"cross-site", "same-site", ""} {
				for _, method := range []string{"POST", "DELETE"} {
					header := []string{"Origin", origin}
					if fetch != "" {
						header = append(header, "Sec-Fetch-Site", fetch)
					}
					want := 403
					if trusted {
						want = 200
					}
					if rec := send(h, method, "https://api.example.com/a", "", header...); rec.Code != want || strings.Contains(rec.Body.String(), "reached") != trusted {
						t.Errorf("%s, %s from %s, %q: got %d, want %d", name, method, origin, fetch, rec.Code, want)
					}
				}
			}
		}
	}
	// Without an Origin, nothing shows that a trusted page sent it.
	for name, h := range hs {
		if rec := send(h, "POST", "/a", "", "Sec-Fetch-Site", "same-site"); rec.Code != 403 {
			t.Errorf("%s, without Origin: got %d", name, rec.Code)
		}
	}
}

// A trusted origin passes the check of the site, and nothing else.
func TestTrustedOriginIsNoLogin(t *testing.T) {
	const app = "https://app.example.com"
	from := func(more ...string) []string {
		return append([]string{"Origin", app, "Sec-Fetch-Site", "same-site"}, more...)
	}
	a := newApp(access.Rules{"POST /notes/{id}": access.Owner("note"), "POST /admin": access.Roles("admin"), "POST /small": access.Public}, "POST /notes/{id}", "POST /admin", "POST /small")
	a.config.Basics = guard.Basics{TrustedOrigins: []string{app}, MaxBody: 5}
	h := a.start(t)
	for _, c := range []struct {
		address, user, body string
		status              int
	}{
		{"/notes/anna-1", "anna,user", "", 200},
		{"/notes/anna-1", "ben,user", "", 404},
		{"/notes/anna-1", "", "", 401},
		{"/admin", "anna,user", "", 403},
		{"/admin", "root,admin", "", 200},
		{"/small", "", "12345", 200},
		{"/small", "", "123456", 413},
	} {
		rec := send(h, "POST", c.address, c.body, from("User", c.user)...)
		if rec.Code != c.status || rec.Header().Get("X-Frame-Options") != "DENY" || rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("%s as %q: got %d %v, want %d", c.address, c.user, rec.Code, rec.Header(), c.status)
		}
	}
	h = around(t, http.HandlerFunc(ok), guard.Basics{TrustedOrigins: []string{app}, MaxBody: 5})
	if rec := send(h, "POST", "/a", "123456", from()...); rec.Code != 413 {
		t.Errorf("WithoutRules, a large body: got %d", rec.Code)
	}
}

// Off on one route lets every site in there. The others still have the list.
func TestTrustedOriginsWithOff(t *testing.T) {
	b := guard.Basics{TrustedOrigins: []string{"https://app.example.com"}, Off: []guard.Off{reason("csrf", "POST /hook")}}
	a := newApp(access.Rules{"POST /hook": access.Public, "POST /a": access.Public}, "POST /hook", "POST /a")
	clear(a.config.Owns)
	a.config.Basics = b
	for name, h := range map[string]http.Handler{"WithoutRules": around(t, http.HandlerFunc(ok), b), "WithRules": a.start(t)} {
		for _, c := range []struct {
			address, origin string
			status          int
		}{
			{"/hook", "https://evil.example", 200}, {"/hook", "https://app.example.com", 200},
			{"/a", "https://evil.example", 403}, {"/a", "https://app.example.com", 200},
		} {
			if rec := send(h, "POST", c.address, "", "Origin", c.origin, "Sec-Fetch-Site", "cross-site"); rec.Code != c.status {
				t.Errorf("%s, %s from %s: got %d, want %d", name, c.address, c.origin, rec.Code, c.status)
			}
		}
	}
}

func TestWrongOrigins(t *testing.T) {
	const (
		form = `an origin is http or https with a host, and a port if it is not the usual one, such as "https://app.example.com"`
		sent = "write the origin as a browser sends it: "
		ip   = "the IP address is not one that a browser sends"
		port = "the port must be from 1 to 65535"
		host = "the name of the host is not valid"
		star = `there are no patterns; name each origin, such as "https://app.example.com"`
		idn  = `write the name in the form that browsers send, which has only ASCII letters and a part that begins with "xn--"`
	)
	var list []string
	want := "guard: the application cannot start, 45 mistakes:"
	for _, c := range [][2]string{
		{"null", "a browser also sends it for a page of an attacker, for example from a sandbox"},
		{"*", star}, {"https://*.example.com", star}, {"https://*", star},
		{"", form}, {"app.example.com", form}, {"localhost:5173", form}, {"//app.example.com", form}, {"https://", form}, {"https:app.example.com", form},
		{"ftp://app.example.com", form}, {"chrome-extension://abc", form}, {" https://app.example.com", form}, {"https://app.example.com ", form},
		{"https://app.example.com\n", form}, {"https://app.example.com:https", form}, {"https://app.example.com, https://b.example.com", form},
		{"HTTPS://app.example.com", sent + "https://app.example.com"}, {"https://App.Example.com", sent + "https://app.example.com"},
		{"https://app.example.com/", sent + "https://app.example.com"}, {"https://app.example.com/login", sent + "https://app.example.com"},
		{"https://app.example.com?", sent + "https://app.example.com"}, {"https://app.example.com?a=b", sent + "https://app.example.com"},
		{"https://app.example.com#", sent + "https://app.example.com"}, {"https://anna@app.example.com", sent + "https://app.example.com"},
		{"https://app.example.com:443", sent + "https://app.example.com"}, {"http://app.example.com:80", sent + "http://app.example.com"},
		{"https://app.example.com:", sent + "https://app.example.com"}, {"https://app.example.com:08443", sent + "https://app.example.com:8443"},
		{"https://app.example.com.", sent + "https://app.example.com"}, {"https://app.example.com.:8443", sent + "https://app.example.com:8443"},
		{"http://[0:0:0:0:0:0:0:1]:5173", sent + "http://[::1]:5173"}, {"http://[2001:DB8::1]", sent + "http://[2001:db8::1]"},
		{"https://app.example.com:0", port}, {"https://app.example.com:65536", port},
		{"https://münchen.example", idn}, {"https://app.example.com。", idn},
		{"http://127.1", ip}, {"http://127.0.0.256", ip}, {"http://0x7f.0x1", ip}, {"http://[::ffff:127.0.0.1]", ip}, {"http://[fe80::1%25eth0]", ip},
		{"https://app..example.com", host}, {"https://-" + strings.Repeat("a", 63) + ".example", host}, {"https://app.example.com..", host},
	} {
		list = append(list, c[0])
		want += "\n  TrustedOrigins " + quoted(c[0]) + ": " + c[1]
	}
	h, err := guard.WithoutRules(http.HandlerFunc(ok), guard.Basics{TrustedOrigins: list})
	if h != nil || err == nil || err.Error() != want {
		t.Errorf("got %v\nwant %s", err, want)
	}

	for _, c := range []struct {
		basics guard.Basics
		want   string // empty: it starts
	}{
		{guard.Basics{TrustedOrigins: []string{}}, ""},
		{guard.Basics{TrustedOrigins: []string{"https://a.example", "http://a.example", "https://a.example:80", "http://a.example:443", "https://xn--mnchen-3ya.example", "https://my_app.example", "http://10.0.0.1"}}, ""},
		{guard.Basics{TrustedOrigins: []string{"https://a.example", "https://b.example", "https://a.example"}}, "1 mistake:\n  TrustedOrigins \"https://a.example\": it is there twice"},
		{guard.Basics{TrustedOrigins: []string{"https://a.example"}, Off: []guard.Off{reason("csrf", "")}},
			"1 mistake:\n  TrustedOrigins has no effect, because Off switches the check off everywhere, and every site may send requests"},
		{guard.Basics{TrustedOrigins: []string{"https://a.example"}, Off: []guard.Off{reason("csrf", "POST /hook"), reason("cache", "")}}, ""},
	} {
		h, err := guard.WithoutRules(http.HandlerFunc(ok), c.basics)
		if c.want == "" && (err != nil || h == nil) || c.want != "" && (h != nil || err == nil || !strings.HasSuffix(err.Error(), c.want)) {
			t.Errorf("%+v: got %v, want %q", c.basics, err, c.want)
		}
	}
	a := newApp(access.Rules{"GET /a": access.Public}, "GET /a")
	clear(a.config.Owns)
	a.config.Basics.TrustedOrigins = []string{"null", "https://a.example/"}
	if h, err := guard.WithRules(&a.mux, a.config); h != nil || err == nil || !strings.Contains(err.Error(), "2 mistakes:\n  TrustedOrigins \"null\"") {
		t.Errorf("WithRules: got %v", err)
	}
}

func quoted(s string) string { return strings.ReplaceAll(`"`+s+`"`, "\n", `\n`) }

// The list belongs to the application, and guard must not change with it.
func TestTrustedOriginsAreCopied(t *testing.T) {
	list := []string{"https://a.example"}
	h := around(t, http.HandlerFunc(ok), guard.Basics{TrustedOrigins: list})
	list[0] = "https://evil.example"
	if rec := send(h, "POST", "/a", "", fromOutside...); rec.Code != 403 {
		t.Errorf("got %d", rec.Code)
	}
}

// Whatever starts is an origin in its one form, and lets in only this one.
func FuzzOrigins(f *testing.F) {
	for _, s := range []string{"https://app.example.com", "http://localhost:5173", "http://[::1]:5173", "http://127.0.0.1", "null", "https://*.example.com", "https://a.example:443", "https://a.example.", "http://0x1"} {
		f.Add(s, "https://evil.example")
		f.Add(s, s+"/")
	}
	f.Fuzz(func(t *testing.T, trusted, other string) {
		h, err := guard.WithoutRules(http.HandlerFunc(ok), guard.Basics{TrustedOrigins: []string{trusted}})
		if err != nil {
			// The good form that the text names must start.
			if _, good, ok := strings.Cut(err.Error(), "as a browser sends it: "); ok {
				if _, err := guard.WithoutRules(http.NotFoundHandler(), guard.Basics{TrustedOrigins: []string{good}}); err != nil {
					t.Errorf("%q: the error names %q, and that is wrong too: %v", trusted, good, err)
				}
			}
			return
		}
		u, err := url.Parse(trusted)
		if err != nil || u.Scheme+"://"+u.Host != trusted || strings.ToLower(trusted) != trusted || strings.ContainsAny(trusted, "*@?#%") || strings.HasSuffix(u.Host, ".") {
			t.Errorf("%q starts", trusted)
		}
		if rec := send(h, "POST", "/a", "", "Origin", trusted, "Sec-Fetch-Site", "cross-site"); rec.Code != 200 {
			t.Errorf("%q does not let itself in", trusted)
		}
		if rec := send(h, "POST", "/a", "", "Origin", other, "Sec-Fetch-Site", "cross-site"); other != trusted && rec.Code != 403 {
			t.Errorf("%q lets %q in", trusted, other)
		}
	})
}
