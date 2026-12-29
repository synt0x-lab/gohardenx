package attack

import (
	"crypto/tls"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/guard"
)

const appHost = "app.example.com"

func refuseHost(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadRequest) }

// hosted is a diary with a check of its own.
func hosted(fits func(*http.Request) bool, refuse http.HandlerFunc) Spec {
	d := newDiary()
	s := d.spec(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !fits(r) {
			refuse(w, r)
			return
		}
		d.ServeHTTP(w, r)
	}))
	s.Hosts = []string{appHost, "www.example.com"}
	s.SkipChecks = map[string]string{Headers: "not what these tests are about", Cookies: "same", NoStore: "same"}
	for route, q := range s.Requests {
		q.MaxBody = 0
		s.Requests[route] = q
	}
	s.Rules["POST /entries/{id}"] = access.Owner("entry")
	return s
}

func exactHost(r *http.Request) bool { return r.Host == appHost || r.Host == "www.example.com" }

// onlyID returns the findings with this ID, and whether there is no other one.
func onlyID(r *report, id string) (out []*finding, only bool) {
	only = true
	for _, f := range r.findings {
		if f.id == id {
			out = append(out, f)
		} else if f.id != crossSiteWrite { // the diary has no check against it
			only = false
		}
	}
	return out, only
}

func TestOwnHostChecks(t *testing.T) {
	forwarded := func(r *http.Request) string { return r.Header.Get("X-Forwarded-Host") }
	for name, c := range map[string]struct {
		fits func(*http.Request) bool
		want []string // what the finding says, nil: nothing is wrong
	}{
		"exact":                   {exactHost, nil},
		"none":                    {func(*http.Request) bool { return true }, []string{otherHost}},
		"the beginning":           {func(r *http.Request) bool { return strings.HasPrefix(r.Host, appHost) }, []string{hostBegins}},
		"the end":                 {func(r *http.Request) bool { return strings.HasSuffix(r.Host, appHost) }, []string{hostEnds}},
		"the domain":              {func(r *http.Request) bool { return strings.HasSuffix(r.Host, "example.com") }, []string{endsWithout(1), hostEnds}},
		"every subdomain":         {func(r *http.Request) bool { return strings.HasSuffix(r.Host, ".example.com") }, []string{hostEnds}},
		"some part":               {func(r *http.Request) bool { return strings.Contains(r.Host, appHost) }, []string{hostBegins, hostEnds}},
		"a name it does not know": {func(r *http.Request) bool { return r.Host != "evil.example" }, []string{otherHost}},
		"only X-Forwarded-Host":   {func(r *http.Request) bool { return forwarded(r) == "" || forwarded(r) == appHost }, []string{otherHost}},
		"X-Forwarded-Host too":    {func(r *http.Request) bool { return exactHost(r) || forwarded(r) == appHost }, []string{hostForwarded}},
		"X-Forwarded-Host first": {func(r *http.Request) bool {
			if h := forwarded(r); h != "" {
				return h == appHost
			}
			return exactHost(r)
		}, []string{hostForwarded}},
		"both, X-Forwarded-Host too": {func(r *http.Request) bool { return exactHost(r) && (forwarded(r) == "" || forwarded(r) == appHost) }, nil},
	} {
		r := check(hosted(c.fits, refuseHost))
		found, only := onlyID(r, foreignHostAnswered)
		if !only || r.count(inconclusive) > 0 {
			t.Errorf("%s: something else is wrong:\n%s", name, r)
		}
		if c.want == nil {
			if len(found) > 0 || r.heldOn["GET /account"] == 0 {
				t.Errorf("%s: got\n%s", name, r)
			}
			continue
		}
		if len(found) != 2 || found[0].route != "GET /account" || found[1].route != "GET /entries/{id}" || !slices.Equal(found[0].what, c.want) || !slices.Equal(found[1].what, c.want) {
			t.Errorf("%s: want %q, got\n%s", name, c.want, r)
		}
		if strings.Count(r.String(), "\nBROKEN  GHX-HOST-01  a request for a foreign host is answered [CWE-346]\n") != 1 {
			t.Errorf("%s: want one entry for both routes:\n%s", name, r)
		}
		if ours := strings.Contains(r.String(), ". If every name below example.com is yours, accept this with an Exception that says so\n"); ours != slices.Equal(c.want, []string{hostEnds}) {
			t.Errorf("%s: whether the report speaks of the domain is wrong:\n%s", name, r)
		}
		if proxy := strings.Contains(r.String(), "If a proxy in front always replaces it"); proxy != slices.Contains(c.want, hostForwarded) {
			t.Errorf("%s: whether the report speaks of a proxy is wrong:\n%s", name, r)
		}
	}
}

// How a foreign host is refused does not matter, but it must be a refusal.
func TestHostRefusals(t *testing.T) {
	status := func(code int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }
	}
	to := func(address string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", strings.ReplaceAll(address, "{host}", r.Host))
			w.WriteHeader(http.StatusMovedPermanently)
		}
	}
	const unclear = "cannot tell whether a foreign host was refused"
	const failed = "a request for a foreign host ended in an error"
	good := check(hosted(exactHost, refuseHost)).held
	for name, c := range map[string]struct {
		refuse http.HandlerFunc
		want   string
	}{
		"400": {status(400), ""}, "403": {status(403), ""}, "404": {status(404), ""}, "421": {status(421), ""},
		"500": {status(500), failed}, "502": {status(502), failed}, "429": {status(429), failed}, "408": {status(408), failed},
		"a panic":                  {func(http.ResponseWriter, *http.Request) { panic("secret") }, failed},
		"200, empty":               {status(200), unclear},
		"200, another page":        {func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "Welcome") }, unclear},
		"to the right name":        {to("https://app.example.com/account"), ""},
		"to the other right name":  {to("https://WWW.example.com./"), ""},
		"to itself":                {to("https://{host}/account"), unclear},
		"to a path":                {to("/start"), unclear},
		"to a name that begins so": {to("https://app.example.com.evil.example/"), unclear},
		"to a name that ends so":   {to("https://evilapp.example.com/"), unclear},
		"to a subdomain":           {to("https://evil.app.example.com/"), unclear},
		"to a part of the name":    {to("https://example.com/"), unclear},
		"with the name as a user":  {to("https://app.example.com@evil.example/"), unclear},
		"to somebody else":         {to("https://other.example/"), unclear},
		"an error with the text": {func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(421)
			_, _ = io.WriteString(w, "anna@example.test")
		}, ""},
	} {
		r := check(hosted(exactHost, c.refuse))
		found, _ := onlyID(r, foreignHostAnswered)
		if len(found) > 0 || c.want == "" && r.count(inconclusive) > 0 || c.want != "" && strings.Count(r.String(), ": "+c.want+"\n") != 2 {
			t.Errorf("%s: want %q, got\n%s", name, c.want, r)
		}
		if want := map[bool]int{true: good, false: good - 2}[c.want == ""]; r.held != want {
			t.Errorf("%s: %d checks held, want %d", name, r.held, want)
		}
		if strings.Contains(r.String(), "secret") {
			t.Errorf("%s: the report has the text of the panic", name)
		}
	}
	// One way is broken, and after it nobody can tell.
	s := hosted(func(r *http.Request) bool { return strings.HasPrefix(r.Host, appHost) }, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(map[bool]int{true: 500, false: 400}[strings.HasSuffix(r.Host, appHost)])
	})
	r := check(s)
	if found, _ := onlyID(r, foreignHostAnswered); len(found) != 2 || !slices.Equal(found[0].what, []string{hostBegins}) || strings.Count(r.String(), ": "+failed+"\n") != 2 {
		t.Errorf("both: got\n%s", r)
	}
}

// A visitor is sent to the login, with the address to come back to, and so is a foreign host.
func TestHostRefusedLikeAVisitor(t *testing.T) {
	a := newTiny()
	s := a.spec()
	s.Hosts = []string{appHost}
	s.Target = Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if who(r) == "" || r.Host != appHost {
			http.Redirect(w, r, "/login?next="+url.QueryEscape("http://"+r.Host+r.URL.Path), http.StatusSeeOther)
			return
		}
		a.ServeHTTP(w, r)
	}))
	wantGreen(t, s)
}

// Everything that the attacks send, and in which words the report has it.
func TestHostsThatAreSent(t *testing.T) {
	for own, want := range map[string]string{
		"app.example.com":      "app.example.com|<x>.example|app.example.com.<x>.example|<x>example.com|<x>app.example.com|<x>.example (app.example.com)",
		"app.example.com:8443": "app.example.com:8443|<x>.example:8443|app.example.com.<x>.example:8443|<x>example.com:8443|<x>app.example.com:8443|<x>.example:8443 (app.example.com:8443)",
		"example.com":          "example.com|<x>.example|example.com.<x>.example|<x>example.com|<x>.example (example.com)",
		"127.0.0.1":            "127.0.0.1|<x>.example|127.0.0.1.<x>.example|<x>127.0.0.1|<x>.example (127.0.0.1)",
		"[::1]:8080":           "[::1]:8080|<x>.example:8080|<x>.example:8080 ([::1]:8080)",
	} {
		a := newTiny()
		var sent []string
		s := a.spec()
		s.Hosts = []string{nameOnly(own)}
		s.Target = Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Host != r.URL.Host || r.Method != http.MethodGet && !strings.HasSuffix(r.Host, own) {
				t.Errorf("%s: %s for %q, and the address has %q", own, r.Method, r.Host, r.URL.Host)
			}
			line := r.Host
			if h := r.Header.Get("X-Forwarded-Host"); h != "" {
				line += " (" + h + ")"
			}
			chance := strings.NewReplacer(own, "", nameOnly(own), "", "example.com", "", ".example", "", ":8443", "", ":8080", "").Replace(r.Host)
			if chance = strings.Trim(chance, "."); chance != "" {
				if len(chance) != 8 {
					t.Errorf("%s: sent %q", own, r.Host)
				}
				line = strings.Replace(line, chance, "<x>", 1)
			}
			note(&sent, line)
			if r.Host != own {
				w.WriteHeader(http.StatusMisdirectedRequest)
				return
			}
			a.ServeHTTP(w, r)
		})).WithHost(own)
		if r := check(s); !r.green() || strings.Join(sent, "|") != want {
			t.Errorf("%s: sent\n%q, want\n%q\n%s", own, strings.Join(sent, "|"), want, r)
		}
	}
	for own, want := range map[string]string{"app.example.com:8443": "Host: attacker.example, as", "[::1]:80": "Host: attacker.example, as"} {
		s := newTiny().spec()
		s.Hosts, s.Target = []string{nameOnly(own)}, s.Target.WithHost(own)
		if r := check(s); !strings.Contains(r.String(), "one of these with "+want) {
			t.Errorf("%s: got\n%s", own, r)
		}
	}
	r := &runner{spec: Spec{Target: Target{host: "app.example.com:8443"}}}
	for kind, want := range map[string]string{
		hostBegins: "Host: app.example.com.attacker.example", hostEnds: "Host: attackerapp.example.com", endsWithout(1): "Host: attackerexample.com", hostForwarded: "Host: attacker.example and X-Forwarded-Host: app.example.com:8443",
	} {
		if got := r.hostInWords(pattern{}, kind); got != want {
			t.Errorf("%s: got %q", kind, got)
		}
	}
}

// nameOnly leaves out the port, as Spec.Hosts needs it.
func nameOnly(host string) string {
	if i := strings.LastIndexByte(host, ':'); i > strings.LastIndexByte(host, ']') {
		return host[:i]
	}
	return host
}

// A test that plays a proxy sends X-Forwarded-Host with every request. A proxy passes on the foreign one.
func TestHostBehindAProxy(t *testing.T) {
	a := newTiny()
	build := func(fits func(host, forwarded string) bool) Spec {
		s := a.spec()
		s.Hosts = []string{appHost}
		s.Requests["GET /me"] = Request{Header: map[string]string{"X-Forwarded-Host": appHost}}
		s.Target = Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !fits(r.Host, r.Header.Get("X-Forwarded-Host")) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			a.ServeHTTP(w, r)
		}))
		return s
	}
	wantGreen(t, build(func(host, forwarded string) bool { return host == appHost && forwarded == appHost }))
	r := check(build(func(_, forwarded string) bool { return forwarded == appHost }))
	if found, only := onlyID(r, foreignHostAnswered); !only || len(found) != 1 || !slices.Equal(found[0].what, []string{hostForwarded}) {
		t.Errorf("got\n%s", r)
	}
}

func TestHostWithGuard(t *testing.T) {
	d := newDiary()
	s := d.spec(guarded(t, d, guard.Basics{Hosts: []string{appHost}}))
	s.Hosts = []string{appHost}
	r := check(s)
	if !r.green() || strings.Contains(r.String(), "foreign host") {
		t.Errorf("with the guard:\n%s", r)
	}
	// Two for the pages, and one for a write from a subdomain, which is the sibling of localhost.
	d = newDiary()
	s = d.spec(guarded(t, d, guard.Basics{Hosts: []string{appHost, "localhost"}}))
	if without := check(s); without.held != r.held-3 || !without.green() {
		t.Errorf("%d checks held with Hosts, and %d without:\n%s", r.held, without.held, without)
	}
	for name, h := range map[string]func(*diary) http.Handler{
		"no Hosts": func(d *diary) http.Handler { return guarded(t, d, guard.Basics{}) },
		"Without": func(d *diary) http.Handler {
			return Without(t, guarded(t, d, guard.Basics{Hosts: []string{appHost}}), nil, "host")
		},
	} {
		d := newDiary()
		s := d.spec(h(d))
		s.Hosts = []string{appHost}
		r := check(s)
		if found, only := onlyID(r, foreignHostAnswered); len(found) != 2 || !only || len(r.findings) != 2 || !slices.Equal(found[0].what, []string{otherHost}) {
			t.Errorf("%s:\n%s", name, r)
		}
	}
}

// The checks of headers, cookies and no-store look at ordinary answers, and not at refusals of a foreign host.
func TestHostRefusalIsNotObserved(t *testing.T) {
	d := newDiary()
	g := guarded(t, d, guard.Basics{})
	s := d.spec(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != appHost {
			http.SetCookie(w, &http.Cookie{Name: "__Host-session", Value: "x"})
			http.Redirect(w, r, "https://"+appHost+"/", http.StatusSeeOther)
			return
		}
		g.ServeHTTP(w, r)
	}))
	s.Hosts = []string{appHost}
	wantGreen(t, s)
}

// The attacks send many foreign hosts, and the report has them. The log is for real ones.
func TestAttackIsNotInTheLog(t *testing.T) {
	var text strings.Builder
	out, flags := log.Writer(), log.Flags()
	defer func() { log.SetOutput(out); log.SetFlags(flags) }()
	log.SetOutput(&text)
	d := newDiary()
	h := guarded(t, d, guard.Basics{Hosts: []string{appHost}})
	s := d.spec(h)
	s.Hosts = []string{appHost}
	if r := check(s); !r.green() || text.Len() > 0 {
		t.Errorf("the log has %q\n%s", text.String(), r)
	}
	// This one is from a Login that forgets the host.
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/account", nil))
	if !strings.Contains(text.String(), "host=example.com\n") {
		t.Errorf("the log has %q", text.String())
	}
}

// The guard has Hosts, and the test does not say which name is right. One entry says so.
func TestGuardRefusesTheTest(t *testing.T) {
	const want = "gohardenx: 0 broken, 1 inconclusive, 0 checks held\n\nINCONCLUSIVE  guard refuses the host of the test\n" +
		"  reason:   Basics.Hosts does not have \"localhost\"; set Spec.Hosts to the names of your application\n"
	d := newDiary()
	with := func(b guard.Basics) http.Handler { return guarded(t, d, b) }
	if r := check(d.spec(with(guard.Basics{Hosts: []string{appHost}}))); !strings.HasPrefix(r.String(), want) || len(r.findings) != 1 {
		t.Errorf("WithoutRules: got\n%s", r)
	}
	a := newLedger(access.Owner("entry").WithRole("user"))
	a.rules["GET /all/{id}"], a.basics.Hosts = access.AnyOf(access.Owner("entry").WithRole("user"), access.Roles("admin")), []string{appHost}
	h, err := a.start()
	if err != nil {
		t.Fatal(err)
	}
	if r := check(a.spec(h)); !strings.HasPrefix(r.String(), want) || len(r.findings) != 1 {
		t.Errorf("WithRules: got\n%s", r)
	}
	s := a.spec(h)
	s.Hosts = []string{appHost}
	if r := check(s); !r.green() {
		t.Errorf("WithRules, with Spec.Hosts: got\n%s", r)
	}

	// The two lists differ.
	s = d.spec(with(guard.Basics{Hosts: []string{appHost}}))
	s.Hosts = []string{"www.example.com"}
	if r := check(s); len(r.findings) != 1 || !strings.Contains(r.String(), "\n  reason:   Basics.Hosts does not have \"www.example.com\"; Spec.Hosts and Target.WithHost must have names of Basics.Hosts\n") {
		t.Errorf("another name: got\n%s", r)
	}
	// LoginCheck is open for every host, and the other routes are not. That is still one entry.
	s = d.spec(with(guard.Basics{Hosts: []string{appHost}, Off: []guard.Off{{Defence: "host", Route: "GET /account", Reason: "a test"}}}))
	if r := check(s); len(r.findings) != 1 || r.findings[0].title != guardRefusesHost || !slices.Equal(sorted(r.findings[0].routes...), []string{"GET /entries/{id}", "POST /entries/{id}", "POST /login"}) {
		t.Errorf("only LoginCheck is open: got\n%s", r)
	}
	// A route that names a host which the guard refuses.
	d.HandleFunc("GET old.example.com/entries", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "all") })
	s = d.spec(with(guard.Basics{Hosts: []string{appHost}}))
	s.Hosts, s.Rules["GET old.example.com/entries"] = []string{appHost}, access.Public
	if r := check(s); len(r.findings) != 1 || !strings.Contains(r.String(), "INCONCLUSIVE  GET old.example.com/entries: "+guardRefusesHost+"\n") ||
		!strings.Contains(r.String(), "  reason:   Basics.Hosts does not have \"old.example.com\"; it is in the pattern of the route, so no browser can open that\n") {
		t.Errorf("a pattern with a host: got\n%s", r)
	}
}

const hostNotTried = "\nNot tried whether the application answers for a foreign host. Set Spec.Hosts to its names.\n"

// Where a foreign host is not tried, the report says so, and nothing is sent there.
func TestHostNotTried(t *testing.T) {
	d := newDiary()
	d.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "fine") })
	d.HandleFunc("GET api.example.com/v1", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "version") })
	d.HandleFunc("GET /plain", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "nothing special") })
	g := guarded(t, d, guard.Basics{Hosts: []string{appHost, "api.example.com"}, Off: []guard.Off{{Defence: "host", Route: "GET /healthz", Reason: "the load balancer asks by IP"}}})
	var foreign []string
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != appHost && r.Host != "api.example.com" {
			note(&foreign, r.Method+" "+strings.TrimRight(r.URL.Path, "0123456789"))
		}
		g.ServeHTTP(w, r)
	})
	s := d.spec(h)
	s.Hosts = []string{appHost, "api.example.com"}
	for route, text := range map[string]string{"GET /healthz": "fine", "GET api.example.com/v1": "version", "GET /plain": ""} {
		s.Rules[route], s.Requests[route] = access.Public, Request{Shows: text}
	}
	r := check(s)
	for _, want := range []string{
		"\nNot tried with a foreign host, because the ordinary answer shows neither the text in\nSees nor a marker. Set Request.Shows:\n  GET /plain\n\n",
		"\nNot tried with a foreign host, because the pattern names the host:\n  GET api.example.com/v1\n\n",
		"\nNot tried with a foreign host, because the check is switched off here in guard:\n  GET /healthz\n\n",
		"\nSwitched off in guard:\n  host on GET /healthz: the load balancer asks by IP\n",
	} {
		if !strings.Contains(r.String(), want) {
			t.Errorf("the report has no\n%s\n%s", want, r)
		}
	}
	if !r.green() || strings.Contains(r.String(), hostNotTried) || !slices.Equal(foreign, []string{"GET /account", "GET /entries/"}) {
		t.Errorf("foreign hosts at %q:\n%s", foreign, r)
	}

	// Under another host, a route that nobody may attack could answer.
	a := newTiny()
	open := a.in(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "I am here") })
	a.HandleFunc("GET /{page}", open)
	a.HandleFunc("GET /start", open)
	s = a.spec()
	s.Hosts, s.LeftOut = []string{appHost}, []LeftOut{{Reason: "a test", Routes: []string{"GET /{page}"}}}
	s.Rules["GET /start"], s.Requests["GET /start"] = access.SignedIn, Request{Shows: "I am here"}
	r = check(s)
	if want := "\nNot tried with a foreign host, because it may reach a route that is left out or has no\nrule. Give that route a rule:\n  GET /me\n  GET /start\n"; !r.green() || !strings.Contains(r.String(), want) {
		t.Errorf("got\n%s", r)
	}

	// Without Hosts, one line says it for all.
	if r := check(newTiny().spec()); !r.green() || strings.Count(r.String(), hostNotTried) != 1 || !slices.Contains(r.notTried, foreignHostAnswered) {
		t.Errorf("without Hosts:\n%s", r)
	}
}

// The first name of Hosts is another host than localhost. The other attacks find the same as before.
func TestHostsHideNothing(t *testing.T) {
	plain, named := faultyApps(t), faultyApps(t)
	for id, s := range named {
		of := func(r *report) []string {
			var out []string
			for _, f := range r.findings {
				if f.id != foreignHostAnswered {
					note(&out, strings.Join([]string{string(f.verdict), f.id, f.route, f.title, strings.Join(f.actors, ",")}, " "))
				}
			}
			slices.Sort(out)
			return out
		}
		s.Hosts = []string{appHost}
		if id == subdomainWrite || id == foreignRead { // these two look for localhost in Origin, as their own name
			inside := s.Target
			s.Target = Target{do: func(r *http.Request) exchange {
				if o := r.Header.Get("Origin"); o != "" {
					r.Header.Set("Origin", strings.Replace(o, appHost, "localhost", 1))
				}
				return inside.do(r)
			}}
		}
		first := plain[id]
		first.Hosts = nil
		before, after := check(first), check(s)
		if id == foreignHostAnswered {
			continue
		}
		if len(of(before)) == 0 || !slices.Equal(of(before), of(after)) {
			t.Errorf("%s: with Hosts\n%s\nand without\n%s", id, strings.Join(of(after), "\n"), strings.Join(of(before), "\n"))
		}
	}
}

func TestHostsInTheSpec(t *testing.T) {
	const bad = "the spec is incomplete: bad Hosts"
	for _, h := range []string{"", "https://app.example.com", "app.example.com:443", "app.example.com:", "app.example.com/", "*.example.com", "anna@app.example.com", "a b", "münchen.example", "::1", "a.example?b", "a.example\n"} {
		s := newTiny().spec()
		s.Hosts = []string{appHost, h}
		if r := check(s); len(r.findings) != 1 || !strings.Contains(r.String(), bad+"\n") {
			t.Errorf("%q: got\n%s", h, r)
		}
	}
	a := newTiny()
	for _, c := range []struct {
		hosts []string
		host  string // of the Target
		first string // of the first request, "" if none is sent
	}{
		{nil, "", "localhost"}, {nil, "www.example.com:80", "www.example.com:80"},
		{[]string{"app.example.com", "www.example.com"}, "", "app.example.com"}, {[]string{"App.Example.com."}, "", "app.example.com"}, {[]string{"[::1]"}, "", "[::1]"},
		{[]string{"app.example.com", "www.example.com"}, "WWW.example.com:80", "WWW.example.com:80"}, {[]string{"[0:0:0:0:0:0:0:1]"}, "[::1]:8080", "[::1]:8080"},
		{[]string{"app.example.com"}, "www.example.com", ""}, {[]string{"app.example.com"}, "localhost:80", ""},
	} {
		s := a.spec()
		var sent []string
		s.Target = Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sent = append(sent, r.Host)
			a.ServeHTTP(w, r)
		}))
		if s.Hosts = c.hosts; c.host != "" {
			s.Target = s.Target.WithHost(c.host)
		}
		r := check(s)
		if c.first == "" {
			if want := "the spec is incomplete: Hosts does not have the host of the Target\n  reason:   all requests are for \"" + c.host + "\"; add it to Hosts, without the port"; len(sent) > 0 || len(r.findings) != 1 || !strings.Contains(r.String(), want) {
				t.Errorf("%+v: got\n%s", c, r)
			}
			continue
		}
		if len(sent) == 0 || sent[0] != c.first {
			t.Errorf("%+v: sent %q\n%s", c, sent, r)
		}
	}
	s := a.spec()
	s.Hosts = []string{appHost}
	if check(s); s.Target.host != "" {
		t.Error("the Spec of the test has changed")
	}
}

// A real server gets the foreign host in the request, and the certificate is still for the right one.
func TestHostOverANetwork(t *testing.T) {
	for _, secure := range []bool{false, true} {
		for _, exact := range []bool{false, true} {
			d := newDiary()
			basics := guard.Basics{}
			if exact {
				basics.Hosts = []string{"example.com"}
			}
			srv := httptest.NewUnstartedServer(guarded(t, d, basics))
			srv.Config.ErrorLog = log.New(io.Discard, "", 0)
			s := d.spec(nil)
			if secure {
				srv.StartTLS()
				srv.TLS.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
					if hello.ServerName != "example.com" {
						t.Errorf("the certificate was asked for %q", hello.ServerName)
					}
					return nil, nil
				}
				s.Target = Loopback(srv.URL).WithCertificate(srv.Certificate()).WithHost("example.com")
			} else {
				srv.Start()
				s.Target = Loopback(srv.URL).WithHost("example.com")
			}
			s.Hosts = []string{"example.com"}
			quietLog(t)
			r := check(s)
			srv.Close()
			if found, only := onlyID(r, foreignHostAnswered); !only || r.count(inconclusive) > 0 || (len(found) == 0) != exact || r.count(broken) > 1 {
				t.Errorf("TLS %t, exact %t: got\n%s", secure, exact, r)
			}
		}
	}
	// The address of Loopback counts as the host.
	d := newDiary()
	srv := httptest.NewServer(d)
	defer srv.Close()
	s := d.spec(nil)
	s.Target, s.Hosts = Loopback(srv.URL), []string{appHost}
	if r := check(s); len(r.findings) != 1 || !strings.Contains(r.String(), "Hosts does not have the host of the Target") {
		t.Errorf("got\n%s", r)
	}
}

func quietLog(t *testing.T) {
	out := log.Writer()
	t.Cleanup(func() { log.SetOutput(out) })
	log.SetOutput(io.Discard)
}

// A page that opens with a secret code.
func TestHostOfALink(t *testing.T) {
	for _, exact := range []bool{false, true} {
		a := newLinkApp("query")
		s := a.spec()
		inside := s.Target
		s.Target = Target{do: func(r *http.Request) exchange {
			if exact && r.Host != appHost {
				return exchange{status: 403, header: http.Header{}}
			}
			return inside.do(r)
		}}
		s.Hosts = []string{appHost}
		r := check(s)
		found, only := onlyID(r, foreignHostAnswered)
		drafts := slices.ContainsFunc(found, func(f *finding) bool { return f.route == "GET /drafts/{id}" })
		if !only || drafts == exact || exact && !r.green() {
			t.Errorf("exact %t: got\n%s", exact, r)
		}
	}
}

// A baseline from before does not take the attack for a new one until the test asks for it.
func TestHostInFiles(t *testing.T) {
	inFolder(t)
	run := func(file, mode string, hosts ...string) *report {
		s := newTiny().spec()
		if s.Hosts = hosts; file == snapFile {
			s.Snapshot = file
		} else {
			s.Baseline = file
		}
		return runFiles(t, s, mode)
	}
	run(snapFile, snapshotKind)
	run(baseFile, baselineKind)
	base, snap := readText(t, baseFile), readText(t, snapFile)
	if strings.Contains(base+snap, "HOST") {
		t.Errorf("without Hosts, the files are\n%s\n%s", base, snap)
	}
	wantGreenFiles(t, run(baseFile, ""))
	wantRed(t, run(baseFile, "", appHost), "BROKEN  GHX-HOST-01", "there are attacks that the baseline does not know", "\tGHX-HOST-01\n")
	run(baseFile, baselineKind, appHost)
	wantGreenFiles(t, run(baseFile, "", appHost), "    only: "+otherHost)
	// Where every host was accepted, one that only begins or ends like the right name is no news.
	for name, fits := range map[string]func(string) bool{
		"the beginning": func(host string) bool { return strings.HasPrefix(host, appHost) },
		"any ending":    func(host string) bool { return strings.HasSuffix(host, "com") },
	} {
		a := newTiny()
		s := a.spec()
		s.Hosts, s.Baseline = []string{appHost}, baseFile
		s.Target = Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if fits(r.Host) {
				a.ServeHTTP(w, r)
				return
			}
			refuseHost(w, r)
		}))
		if r := runFiles(t, s, ""); r.count(broken) > 0 || len(r.inBaseline) != 1 {
			t.Errorf("%s in place of all:\n%s", name, r)
		}
	}
	if r := run(snapFile, "", appHost); len(r.findings) != 1 || r.findings[0].id != foreignHostAnswered {
		t.Errorf("with the snapshot:\n%s", r)
	}
}

// A check that compares only the end of its own name was found for localhost, and still is.
func TestOriginBelowTheOwnName(t *testing.T) {
	for own, want := range map[string]string{
		"app.example.com": "an Origin in a subdomain of the application, Sec-Fetch-Site: same-site", "example.com": "an Origin in the same domain, Sec-Fetch-Site: same-site",
		"localhost": "an Origin in the same domain, Sec-Fetch-Site: same-site",
	} {
		a, s := editor("POST")
		s = withLogin(s, refuse(func(r *http.Request) bool {
			return !strings.HasSuffix(r.Header.Get("Origin"), "."+own) && r.Header.Get("Origin") != "http://"+own
		}, a), "cookie")
		s.Hosts = []string{own}
		r := check(s)
		found, _ := onlyID(r, subdomainWrite)
		if len(found) != 1 || !strings.Contains(r.String(), want) {
			t.Errorf("%s: got\n%s", own, r)
		}
	}
}

// Only what the test asks for with Hosts is new. No request goes out twice.
func TestOriginsWithHosts(t *testing.T) {
	origins := func(host string, hosts ...string) string {
		a, s := editor("POST")
		var sent []string
		s = withLogin(s, refuse(func(r *http.Request) bool {
			if o := r.Header.Get("Origin"); o != "" && o != "http://"+r.Host {
				sent = append(sent, strings.TrimPrefix(o, "http://"))
			}
			return r.Header.Get("Origin") != "http://"+r.Host
		}, a), "cookie")
		s.Target, s.Hosts = s.Target.WithHost(host), hosts
		if r := check(s); r.count(inconclusive) > 0 {
			t.Errorf("%s: got\n%s", host, r)
		}
		return strings.Join(sent, "|")
	}
	const old = "https://attacker.example|https://attacker.example|null|"
	for _, c := range [][3]string{
		{"app.example.com", "", old + "attacker.example.com"}, {"app.example.com", "app.example.com", old + "attacker.example.com|attacker.app.example.com"},
		{"localhost", "", old + "attacker.localhost"}, {"localhost", "localhost", old + "attacker.localhost"}, {"example.com", "example.com", old + "attacker.example.com"},
	} {
		if got := origins(c[0], strings.Fields(c[1])...); got != c[2] {
			t.Errorf("%q with Hosts %q: sent\n%s, want\n%s", c[0], c[1], got, c[2])
		}
	}
}

// The code in place of a check of the host runs only for a foreign one, and Prove knows that.
func init() {
	c := proofCases["no proofs"] // for its type
	c.green, c.want, c.not = true, []string{"\nGUARDED  host:", "GHX-HOST-01"}, []string{"UNPROVEN", "UNGUARDED"}
	c.run = func(t *testing.T) {
		Prove(t, func(_ *testing.T, off string) Spec {
			a, trace := newTiny(), &Trace{}
			s := a.spec()
			s.Trace, s.Hosts = trace, []string{appHost}
			s.Target = Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Host != appHost {
					if off != "host" {
						refuseHost(w, r)
						return
					}
					trace.Ran("host")
				}
				a.ServeHTTP(w, r)
			}))
			return s
		}, "host")
	}
	proofCases["a check of the host"] = c
}

// Who answers for every name below the own domain accepts that. This must not hide a check that lets the
// names of others in too.
func TestHostOfTheDomain(t *testing.T) {
	onDay(t, "2027-01-01 12:00:00")
	inFolder(t)
	const one, two = "a name that ends with yours without its first part", "a name that ends with yours without its first 2 parts"
	type check struct {
		ends string   // what the check compares; "" is the exact one, "*" lets everything in
		want []string // what gets through
		ours string   // the domain in the advice
	}
	for own, c := range map[string]struct{ right, hole check }{
		"app.example.com":   {check{".example.com", []string{hostEnds}, "example.com"}, check{"example.com", []string{one, hostEnds}, ""}},
		"app.example.co.uk": {check{".example.co.uk", []string{hostEnds}, "example.co.uk"}, check{"example.co.uk", []string{one, hostEnds}, "co.uk"}},
		"a.b.example.com":   {check{".example.com", []string{one, hostEnds}, "example.com"}, check{"example.com", []string{two, one, hostEnds}, ""}},
		"b.c.example.com":   {check{".c.example.com", []string{hostEnds}, "c.example.com"}, check{".example.com", []string{one, hostEnds}, "example.com"}},
		"example.com":       {check{".example.com", nil, ""}, check{"example.com", []string{hostEnds}, ""}},
		"example.co.uk":     {check{".example.co.uk", nil, ""}, check{"example.co.uk", []string{hostEnds}, "co.uk"}},
		"localhost":         {check{".localhost", nil, ""}, check{"localhost", []string{hostEnds}, ""}},
		"127.0.0.1":         {check{".127.0.0.1", nil, ""}, check{"127.0.0.1", []string{hostEnds}, ""}},
		"[::1]":             {check{"", nil, ""}, check{"*", []string{otherHost}, ""}},
	} {
		build := func(ends string) Spec {
			s := hosted(func(r *http.Request) bool {
				return r.Host == own || ends == "*" || ends != "" && strings.HasSuffix(r.Host, ends)
			}, refuseHost)
			s.Hosts = []string{own}
			const write = "POST /entries/{id}" // the diary itself has no check against CSRF
			s.LeftOut = append(s.LeftOut, LeftOut{Reason: "a test", Routes: []string{write}})
			delete(s.Rules, write)
			delete(s.Requests, write)
			return s
		}
		run := func(s Spec) (*report, []*finding) {
			r := runFiles(t, s, "")
			found, _ := onlyID(r, foreignHostAnswered)
			return r, found
		}
		if r, _ := run(build("")); !r.green() {
			t.Errorf("%s, exact:\n%s", own, r)
		}
		var accepted []Exception
		for i, k := range []check{c.right, c.hole} {
			r, found := run(build(k.ends))
			if len(k.want) == 0 {
				if !r.green() {
					t.Errorf("%s, %q:\n%s", own, k.ends, r)
				}
				continue
			}
			if len(found) != 2 || !slices.Equal(found[0].what, k.want) {
				t.Errorf("%s, %q: want %q, got\n%s", own, k.ends, k.want, r)
				continue
			}
			advice := "If every name below " + k.ours + " is yours, accept this with an Exception that says so"
			if strings.Contains(found[0].evidence, "If every name below") != (k.ours != "") || !strings.HasSuffix(found[0].evidence, advice) && k.ours != "" {
				t.Errorf("%s, %q: the evidence is %q", own, k.ends, found[0].evidence)
			}
			for _, f := range found {
				if i == 0 {
					accepted = append(accepted, Exception{Route: f.route, Finding: f.id, Evidence: f.evidence, Reason: "all names are ours", Until: "2027-01-31"})
				}
			}
		}
		if len(accepted) > 0 {
			s := build(c.right.ends)
			s.Exceptions = accepted
			if r, found := run(s); len(found) > 0 || len(r.accepted) != 2 {
				t.Errorf("%s: the exception does not fit:\n%s", own, r)
			}
			s = build(c.hole.ends)
			s.Exceptions = accepted
			if r, found := run(s); len(found) != 2 || len(r.accepted) > 0 {
				t.Errorf("%s: the exception hides the hole:\n%s", own, r)
			}
		}
		if err := os.Remove(baseFile); err != nil && !os.IsNotExist(err) { // of the name before
			t.Fatal(err)
		}
		right, hole := build(c.right.ends), build(c.hole.ends)
		right.Baseline, hole.Baseline = baseFile, baseFile
		if r := runFiles(t, right, baselineKind); r.count(broken) > 0 && len(accepted) == 0 {
			t.Errorf("%s: writing the baseline:\n%s", own, r)
		}
		if r, found := run(right); len(found) > 0 || r.count(inconclusive) > 0 || len(r.inBaseline) != len(accepted) {
			t.Errorf("%s: the baseline does not fit:\n%s", own, r)
		}
		if r, found := run(hole); len(found) != 2 {
			t.Errorf("%s: the baseline hides the hole:\n%s", own, r)
		}
	}
}

// An ending never explains another way.
func TestAdviceOnlyForEndings(t *testing.T) {
	for _, c := range []struct {
		name     string
		answered []string
		want     string
	}{
		{"a.b.c.example.com", []string{hostEnds}, "b.c.example.com"},
		{"a.b.c.example.com", []string{endsWithout(2), endsWithout(1), hostEnds}, "example.com"},
		{"a.b.c.example.com", []string{endsWithout(3), endsWithout(2), endsWithout(1), hostEnds}, ""},
		{"a.b.c.example.com", []string{hostBegins, hostEnds}, ""}, {"a.b.c.example.com", []string{hostEnds, hostForwarded}, ""},
		{"a.b.c.example.com", []string{otherHost}, ""}, {"app.example.com.", []string{hostEnds}, "example.com"},
		{"example.com.", []string{hostEnds}, ""}, {"10.0.0.1", []string{hostEnds}, ""},
	} {
		if got := wholeDomain(c.name, c.answered); got != c.want {
			t.Errorf("%+v: got %q", c, got)
		}
	}
}

func TestExceptionForAHost(t *testing.T) {
	onDay(t, "2027-01-01 12:00:00")
	s := newTiny().spec()
	s.Hosts = []string{appHost}
	f, _ := onlyID(check(s), foreignHostAnswered)
	s.Exceptions = []Exception{{Route: "GET /me", Finding: foreignHostAnswered, Evidence: f[0].evidence, Reason: "a proxy refuses them", Until: "2027-01-31"}}
	if r := check(s); !r.green() || len(r.accepted) != 1 {
		t.Errorf("got\n%s", r)
	}
}

// Code in place of a defence explains the finding only if it ran for a foreign host.
func TestKindOfAHostFinding(t *testing.T) {
	s := newTiny().spec()
	s.Hosts = []string{appHost}
	if f, _ := onlyID(check(s), foreignHostAnswered); len(f) != 1 || f[0].kind() != onHost {
		t.Errorf("got %+v", f)
	}
}
