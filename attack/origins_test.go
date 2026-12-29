package attack

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/guard"
	"github.com/synt0x-lab/gohardenx/internal/seam"
)

func TestLookalikes(t *testing.T) {
	const own = "http://localhost"
	same, cross := "same-site ", "cross-site "
	all := []string{}
	for _, c := range []struct {
		trusted []string // sorted, as the report has them
		own     string
		want    []string
	}{
		{nil, own, nil},
		{[]string{"https://app.example.com"}, own, []string{same + "https://attacker.example.com", cross + "https://app.example.com.attacker.example",
			same + "https://attackerapp.example.com", cross + "http://app.example.com"}},
		{[]string{"https://example.com:8443"}, own, []string{same + "https://attacker.example.com:8443", cross + "https://example.com.attacker.example:8443",
			cross + "https://attackerexample.com:8443", cross + "http://example.com:8443"}},
		{[]string{"http://localhost:5173"}, own, []string{same + "http://attacker.localhost:5173", cross + "http://localhost.attacker.example:5173",
			cross + "http://attackerlocalhost:5173", cross + "http://localhost:8080"}},
		{[]string{"http://127.0.0.1:5173"}, own, []string{cross + "http://127.0.0.2:5173", cross + "http://127.0.0.1.attacker.example:5173", cross + "http://127.0.0.1:8080"}},
		{[]string{"http://[::1]:5173"}, own, []string{cross + "http://[::2]:5173", cross + "http://[::1]:8080"}},
		{[]string{"https://[::1]"}, own, []string{cross + "https://[::2]", cross + "http://[::1]"}},
		{[]string{"http://255.255.255.255"}, own, []string{cross + "http://255.255.255.254", cross + "http://255.255.255.255.attacker.example", cross + "http://255.255.255.255:8080"}},
		// What is trusted too, or is the application itself, is no attack.
		{[]string{"http://app.example.com", "https://app.example.com"}, own, []string{same + "http://attacker.example.com", cross + "http://app.example.com.attacker.example",
			same + "http://attackerapp.example.com", cross + "http://app.example.com:8080", same + "https://attacker.example.com", cross + "https://app.example.com.attacker.example",
			same + "https://attackerapp.example.com"}},
		{[]string{"https://localhost"}, own, []string{same + "https://attacker.localhost", cross + "https://localhost.attacker.example", cross + "https://attackerlocalhost"}},
		{[]string{"http://127.0.0.1:8080", "http://127.0.0.1:8082"}, "http://127.0.0.1:8081", []string{cross + "http://127.0.0.2:8080", cross + "http://127.0.0.1.attacker.example:8080",
			cross + "http://127.0.0.1:8083", cross + "http://127.0.0.2:8082", cross + "http://127.0.0.1.attacker.example:8082"}},
		// Each only once.
		{[]string{"https://app.example.com", "https://www.example.com"}, own, []string{same + "https://attacker.example.com", cross + "https://app.example.com.attacker.example",
			same + "https://attackerapp.example.com", cross + "http://app.example.com", cross + "https://www.example.com.attacker.example", same + "https://attackerwww.example.com", cross + "http://www.example.com"}},
		{[]string{"https://" + strings.Repeat("a", 56) + ".example"}, own, []string{same + "https://attacker." + strings.Repeat("a", 56) + ".example",
			cross + "https://" + strings.Repeat("a", 56) + ".example.attacker.example", cross + "http://" + strings.Repeat("a", 56) + ".example"}},
	} {
		var got []string
		for _, f := range lookalikes(c.trusted, c.own) {
			got = append(got, f.fetch+" "+f.origin)
			note(&all, f.origin)
			if f.origin == c.own || slices.Contains(c.trusted, f.origin) {
				t.Errorf("%q is allowed", f.origin)
			}
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%q:\ngot  %q\nwant %q", c.trusted, got, c.want)
		}
	}
	// guard takes only what a browser can send.
	if _, err := guard.WithoutRules(http.NotFoundHandler(), guard.Basics{TrustedOrigins: all}); err != nil {
		t.Error(err)
	}
}

const app = "https://app.example.com"

// ownCheck stands in front of a guard that has the list. It compares Origin by itself, and guard no longer
// sees where a request comes from.
func ownCheck(t testing.TB, d *diary, trusted string, fits func(origin string) bool) http.Handler {
	t.Helper()
	inside := guarded(t, d, guard.Basics{TrustedOrigins: []string{trusted}})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if o := r.Header.Get("Origin"); r.Method == http.MethodPost && o != "" && o != "http://"+r.Host {
			if !fits(o) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			r.Header.Del("Origin")
			r.Header.Del("Sec-Fetch-Site")
		}
		inside.ServeHTTP(w, r)
	})
}

// The host of the test is localhost, so only the list tells which names are close to a trusted one.
func TestTooWideOrigins(t *testing.T) {
	host := func(o string) string { _, h, _ := strings.Cut(o, "://"); return h }
	for name, c := range map[string]struct {
		trusted string
		fits    func(string) bool
		want    string // empty: nothing is wrong
		origin  string
	}{
		"exact":                 {app, func(o string) bool { return o == app }, "", ""},
		"every subdomain":       {app, func(o string) bool { return strings.HasSuffix(o, ".example.com") }, subdomainWrite, "https://attacker.example.com, Sec-Fetch-Site: same-site"},
		"the end":               {app, func(o string) bool { return strings.HasSuffix(o, "app.example.com") }, subdomainWrite, "https://attackerapp.example.com, Sec-Fetch-Site: same-site"},
		"the beginning":         {app, func(o string) bool { return strings.HasPrefix(o, app) }, crossSiteWrite, app + ".attacker.example, Sec-Fetch-Site: cross-site"},
		"no scheme":             {app, func(o string) bool { return host(o) == "app.example.com" }, crossSiteWrite, "http://app.example.com, Sec-Fetch-Site: cross-site"},
		"localhost, exact":      {"http://localhost:5173", func(o string) bool { return o == "http://localhost:5173" }, "", ""},
		"localhost, every port": {"http://localhost:5173", func(o string) bool { return strings.HasPrefix(o, "http://localhost:") }, crossSiteWrite, "http://localhost:8080, Sec-Fetch-Site: cross-site"},
		"every loopback":        {"http://127.0.0.1:5173", func(o string) bool { return strings.HasPrefix(o, "http://127.") && strings.HasSuffix(o, ":5173") }, crossSiteWrite, "http://127.0.0.2:5173, Sec-Fetch-Site: cross-site"},
	} {
		d := newDiary()
		r := check(d.spec(ownCheck(t, d, c.trusted, c.fits)))
		if c.want == "" {
			if !r.green() {
				t.Errorf("%s: got\n%s", name, r)
			}
			continue
		}
		if len(r.findings) != 1 || r.findings[0].id != c.want || !strings.Contains(r.String(), "Origin: "+c.origin) {
			t.Errorf("%s: want only %s with %s, got\n%s", name, c.want, c.origin, r)
		}
	}
}

// What the attacks send depends on the list, and guard refuses all of it.
func TestOriginsThatAreSent(t *testing.T) {
	const old = "http://localhost same-origin|https://attacker.example cross-site|https://attacker.example |null |http://attacker.localhost same-site"
	const more = "|https://attacker.example.com same-site|https://app.example.com.attacker.example cross-site|https://attackerapp.example.com same-site|http://app.example.com cross-site"
	for name, c := range map[string]struct {
		basics guard.Basics
		want   string
	}{
		"no list": {guard.Basics{}, old},
		"a list":  {guard.Basics{TrustedOrigins: []string{app}}, old + more},
	} {
		d := newDiary()
		g := guarded(t, d, c.basics)
		var sent []string
		seen := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/entries/") {
				note(&sent, r.Header.Get("Origin")+" "+r.Header.Get("Sec-Fetch-Site"))
			}
			g.ServeHTTP(w, r)
		})
		if r := check(d.spec(seen)); !r.green() || strings.Join(sent, "|") != c.want {
			t.Errorf("%s: sent %q\n%s", name, sent, r)
		}
		// Over a network, nobody can ask for the list.
		srv := httptest.NewServer(seen)
		s := d.spec(seen)
		s.Target, sent = Loopback(srv.URL), nil
		r := check(s)
		srv.Close()
		if !r.green() || len(sent) != 5 || strings.Contains(r.String(), "Trusted origins") {
			t.Errorf("%s, over a network: sent %q\n%s", name, sent, r)
		}
	}
	// WithRules has the same list.
	a := newLedger(access.Owner("entry").WithRole("user"))
	a.rules["GET /all/{id}"], a.basics = access.AnyOf(access.Owner("entry").WithRole("user"), access.Roles("admin")), guard.Basics{TrustedOrigins: []string{app}}
	h, err := a.start()
	if err != nil {
		t.Fatal(err)
	}
	if r := check(a.spec(h)); !r.green() || !strings.Contains(r.String(), "\nTrusted origins in guard:\n  "+app+"\n") {
		t.Errorf("WithRules: got\n%s", r)
	}
}

func TestTrustedOriginIsShown(t *testing.T) {
	d := newDiary()
	inside := guarded(t, d, guard.Basics{TrustedOrigins: []string{app, "http://localhost:5173"}})
	h := guarded(t, inside, guard.Basics{TrustedOrigins: []string{app}, Off: []guard.Off{{Defence: "body", Reason: "a test"}}})
	const want = "\nSwitched off in guard:\n  body on every route: a test\n\nTrusted origins in guard:\n  http://localhost:5173\n  https://app.example.com\n\n"
	if r := check(d.spec(h)); !r.green() || strings.Count(r.String(), want) != 1 {
		t.Errorf("got\n%s", r)
	}
	d = newDiary()
	if r := check(d.spec(guarded(t, d, guard.Basics{TrustedOrigins: []string{}}))); !r.green() || strings.Contains(r.String(), "rusted") {
		t.Errorf("without a list:\n%s", r)
	}
	// The list of the guard stays in its own order.
	list := []string{"https://b.example", "https://a.example"}
	r := report{guards: []*metGuard{{about: &seam.Guard{Origins: list}}}}
	if got := r.trusted(); !slices.Equal(got, []string{"https://a.example", "https://b.example"}) || list[0] != "https://b.example" {
		t.Errorf("got %q, and the list is %q", got, list)
	}
}

func TestSnapshotOfTrustedOrigins(t *testing.T) {
	inFolder(t)
	run := func(kind string, origins ...string) *report {
		t.Helper()
		d := newDiary()
		s := d.spec(guarded(t, d, guard.Basics{TrustedOrigins: origins}))
		s.Snapshot = snapFile
		return runFiles(t, s, kind)
	}
	const field = "trusted_origins_in_guard"
	run(snapshotKind)
	before := readText(t, snapFile)
	if strings.Contains(before, field) {
		t.Errorf("without a list:\n%s", before)
	}
	const title = "INCONCLUSIVE  the trusted origins in guard differ from the snapshot\n"
	r := run("", app)
	wantRed(t, r, title, "\t+ "+app+"\n")
	if len(r.findings) != 1 {
		t.Errorf("got\n%s", r)
	}
	run(snapshotKind, app)
	after := readText(t, snapFile)
	if want := strings.Replace(before, ",\n  \"routes\": [", ",\n  \""+field+"\": [\n    \""+app+"\"\n  ],\n  \"routes\": [", 1); after != want {
		t.Errorf("got\n%s\nwant\n%s", after, want)
	}
	wantGreenFiles(t, run("", app))
	wantRed(t, run("", "http://localhost:5173"), title, "\t- "+app+"\n\t+ http://localhost:5173\n")
	wantRed(t, run(""), title, "\t- "+app+"\n")
	run(snapshotKind)
	if readText(t, snapFile) != before {
		t.Error("without the list, the old file does not come back")
	}
}

// A test can take the check out of a guard with a list too.
func TestWithoutCSRFAndTrustedOrigins(t *testing.T) {
	d := newDiary()
	trace := &Trace{}
	s := d.spec(Without(t, guarded(t, d, guard.Basics{TrustedOrigins: []string{app}, HSTS: time.Hour}), trace, "csrf"))
	s.Trace = trace
	if r := check(s); len(r.findings) != 1 || r.findings[0].id != crossSiteWrite {
		t.Errorf("got\n%s", r)
	}
}
