package attack

import (
	"flag"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/guard"
	"github.com/synt0x-lab/gohardenx/internal/seam"
	"github.com/synt0x-lab/gohardenx/route"
)

// shared is an application with guard.WithRules, and a spec that reads the same rules.
func shared(t testing.TB, change func(*ledger)) (*ledger, http.Handler) {
	t.Helper()
	a := newLedger(access.Owner("entry").WithRole("user"))
	a.rules["GET /all/{id}"] = access.AnyOf(access.Owner("entry").WithRole("user"), access.Roles("admin"))
	if change != nil {
		change(a)
	}
	h, err := a.start()
	if err != nil {
		t.Fatal(err)
	}
	return a, h
}

func found(t *testing.T, r *report, titles ...string) {
	t.Helper()
	var got []string
	for _, f := range r.findings {
		got = append(got, strings.TrimPrefix(f.route+": "+f.title, ": "))
	}
	if !slices.Equal(got, titles) {
		t.Errorf("got  %q\nwant %q\n%s", got, titles, r)
	}
}

// runWithFiles is like Run, as another run of go test.
func runWithFiles(t *testing.T, s Spec) *report {
	t.Helper()
	forget(t)
	return checkWithFiles(s, "TestSecurity")
}

const noSnapshot = "the spec is incomplete: no Snapshot"

func TestSnapshotRequired(t *testing.T) {
	inFolder(t)
	a, h := shared(t, nil)
	r := runWithFiles(t, a.spec(h))
	found(t, r, noSnapshot)
	const want = `
INCONCLUSIVE  the spec is incomplete: no Snapshot
  reason:   the application checks its rules with guard.WithRules. If this test reads the same rules, no attack notices a wrong one. A snapshot shows each change of them: set Spec.Snapshot, for example to "testdata/permissions.json", and run the test again. It says how to create the file
`
	if !strings.Contains(r.String(), want) {
		t.Errorf("got\n%s", r)
	}
	// With one, it goes the usual way: created by hand, and then green.
	s := a.spec(h)
	s.Snapshot = snapFile
	found(t, runWithFiles(t, s), "the snapshot does not exist")
	t.Setenv(updateVar, snapshotKind)
	found(t, runWithFiles(t, s), "the snapshot was written")
	t.Setenv(updateVar, "")
	found(t, runWithFiles(t, s))

	// One request that meets the guard is enough.
	d := newDiary()
	for name, front := range map[string]func(guarded http.Handler, bare http.Handler) http.Handler{
		"for one route": func(g, bare http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "POST" && strings.HasPrefix(r.URL.Path, "/entries/") {
					g.ServeHTTP(w, r)
					return
				}
				bare.ServeHTTP(w, r)
			})
		},
		"for one user": func(g, bare http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if c, err := r.Cookie("__Host-session"); err == nil && d.sessions[c.Value] == "ben" {
					g.ServeHTTP(w, r)
					return
				}
				bare.ServeHTTP(w, r)
			})
		},
		"for one request": func(g, bare http.Handler) http.Handler {
			n := 0
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if n++; n == 25 {
					g.ServeHTTP(w, r)
					return
				}
				bare.ServeHTTP(w, r)
			})
		},
		"inside WithoutRules": func(g, _ http.Handler) http.Handler { return guarded(t, g, guard.Basics{}) },
		"with a time limit":   func(g, _ http.Handler) http.Handler { return http.TimeoutHandler(g, time.Minute, "") },
	} {
		*d = *newDiary() //nolint:govet // nobody uses the old one any more
		bare := guarded(t, &d.Mux, guard.Basics{})
		rules := d.spec(bare).Rules
		h, err := guard.WithRules(forward(rules, &d.Mux), guard.Config{
			Rules: open(rules), User: func(*http.Request) (guard.User, error) { return guard.User{}, nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		if r := runWithFiles(t, d.spec(front(h, bare))); !slices.ContainsFunc(r.findings, func(f *finding) bool { return f.title == noSnapshot }) {
			t.Errorf("%s:\n%s", name, r)
		}
		s := d.spec(front(h, bare))
		s.Snapshot = "testdata/" + strings.ReplaceAll(name, " ", "-") + ".json"
		found(t, runWithFiles(t, s), "the snapshot does not exist")
	}
}

// forward is a mux with these routes that leaves everything to h.
func forward(rules access.Rules, h http.Handler) *route.Mux {
	var mux route.Mux
	for key := range rules {
		mux.Handle(key, http.HandlerFunc(h.ServeHTTP))
	}
	return &mux
}

// open lets everybody in: the application behind checks everything itself.
func open(rules access.Rules) access.Rules {
	out := access.Rules{}
	for key := range rules {
		out[key] = access.Public
	}
	return out
}

// Known limits, as the documentation says: without a Handler, or behind something that gives the
// request a new context, nobody can ask the guard.
func TestSnapshotNotRequired(t *testing.T) {
	inFolder(t)
	a, h := shared(t, nil)
	srv := httptest.NewServer(h)
	defer srv.Close()
	s := a.spec(h)
	s.Target = Loopback(srv.URL)
	s.Routes = slices.DeleteFunc(slices.Clone(s.Routes), func(r string) bool { return r == "GET /me/more" })
	found(t, runWithFiles(t, s))
	s = a.spec(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r.WithContext(t.Context())) }))
	found(t, runWithFiles(t, s))
	d := newDiary()
	found(t, runWithFiles(t, d.spec(guarded(t, d, guard.Basics{})))) // WithoutRules has no list
}

// A rule that is wrong in the shared list: the attacks find nothing, because the application does what
// the rule says. The snapshot names the route, and who gets in now.
func TestWrongSharedRule(t *testing.T) {
	inFolder(t)
	wrong := func(a *ledger) { a.equal, a.rules["GET /entries/{id}"] = true, access.SignedIn.On("entry") }
	a, h := shared(t, wrong)
	r := runWithFiles(t, a.spec(h))
	found(t, r, noSnapshot)
	if r.count(broken) != 0 {
		t.Errorf("got\n%s", r)
	}
	a, h = shared(t, nil)
	s := a.spec(h)
	s.Snapshot = snapFile
	t.Setenv(updateVar, snapshotKind)
	found(t, runWithFiles(t, s), "the snapshot was written")
	before := readText(t, snapFile)

	a, h = shared(t, wrong)
	s = a.spec(h)
	s.Snapshot = snapFile
	t.Setenv(updateVar, "")
	r = runWithFiles(t, s)
	found(t, r, "GET /entries/{id}: the permissions differ from the snapshot")
	for _, want := range []string{"! ben (user), of another user: refused -> allowed", "! root (admin), of another user: refused -> allowed",
		"- token of anna (token), own: refused", "- rule: owner of entry with role user", "+ rule: every signed-in user"} {
		if !strings.Contains(r.String(), want) {
			t.Errorf("the report lacks %q\n%s", want, r)
		}
	}
	// To take it over is a step of its own, which is not green either, and the file shows it.
	t.Setenv(updateVar, snapshotKind)
	found(t, runWithFiles(t, s), "the snapshot was written")
	if after := readText(t, snapFile); after == before || !strings.Contains(after, `{"route": "GET /entries/{id}", "rule": ["every signed-in user", "works on entry"]`) {
		t.Errorf("got\n%s", after)
	}
}

func TestOffInSnapshot(t *testing.T) {
	const post = "POST /entries/{id}"
	reason := func(why string) guard.Basics {
		return guard.Basics{Off: []guard.Off{{Defence: "csrf", Route: post, Reason: why}, {Defence: "body", Reason: "the proxy\nhas a limit"}}}
	}
	inside := func(b guard.Basics) Spec {
		a, h := shared(t, func(a *ledger) { a.basics = b })
		return a.spec(h)
	}
	for name, spec := range map[string]func(guard.Basics) Spec{
		"WithRules": inside,
		"WithoutRules": func(b guard.Basics) Spec {
			if len(b.Off) > 0 { // exact addresses here
				b.Off[0].Route, b.Off[1].Route = "POST /hooks/a", "POST /login"
			}
			d := newDiary()
			return d.spec(guarded(t, d, b))
		},
	} {
		t.Run(name, func(t *testing.T) {
			inFolder(t)
			run := func(b guard.Basics, update string) *report {
				s := spec(b)
				s.Snapshot = snapFile
				t.Setenv(updateVar, update)
				return runWithFiles(t, s)
			}
			csrf, body := "csrf on "+post, "body on every route"
			if name == "WithoutRules" {
				csrf, body = "csrf on POST /hooks/a", "body on POST /login"
			}
			found(t, run(guard.Basics{}, snapshotKind), "the snapshot was written")
			if text := readText(t, snapFile); strings.Contains(text, "guard") {
				t.Errorf("nothing is switched off:\n%s", text)
			}
			found(t, run(guard.Basics{}, ""))
			r := run(reason("programs use it"), "")
			found(t, r, "what is switched off in guard differs from the snapshot")
			for _, want := range []string{"+ " + csrf + ": programs use it", "+ " + body + ": the proxy has a limit"} {
				if !strings.Contains(r.String(), want) {
					t.Errorf("the report lacks %q\n%s", want, r)
				}
			}
			// The update is not green, and says to read the difference.
			found(t, run(reason("programs use it"), snapshotKind), "the snapshot was written")
			const list = "  \"left_out\": [],\n  \"switched_off_in_guard\": [\n" +
				"    {\"what\": \"%s\", \"reason\": \"the proxy has a limit\"},\n    {\"what\": \"%s\", \"reason\": \"programs use it\"}\n  ],\n  \"routes\": [\n"
			if text := readText(t, snapFile); !strings.Contains(text, fmt.Sprintf(list, body, csrf)) {
				t.Errorf("got\n%s", text)
			}
			found(t, run(reason("programs use it"), ""))
			r = run(reason("nobody uses it"), "")
			if found(t, r, "what is switched off in guard differs from the snapshot"); !strings.Contains(r.String(), "! "+csrf+": programs use it -> nobody uses it") {
				t.Errorf("another reason:\n%s", r)
			}
			r = run(guard.Basics{}, "")
			if found(t, r, "what is switched off in guard differs from the snapshot"); !strings.Contains(r.String(), "- "+csrf) {
				t.Errorf("switched on again:\n%s", r)
			}
		})
	}
}

// under is the spec for the application behind a prefix.
func under(s Spec, prefix string) Spec {
	at := func(key string) string {
		p, _ := parsePattern(key)
		p.path = prefix + p.path
		return p.String()
	}
	out := s
	out.Routes, out.Rules, out.Requests, out.Objects = nil, access.Rules{}, map[string]Request{}, map[string]Object{}
	for _, r := range s.Routes {
		out.Routes = append(out.Routes, at(r))
	}
	for k, v := range s.Rules {
		out.Rules[at(k)] = v
	}
	for k, v := range s.Requests {
		out.Requests[at(k)] = v
	}
	for k, v := range s.Objects {
		v.Read = at(v.Read)
		out.Objects[k] = v
	}
	out.LoginCheck = at(s.LoginCheck)
	return out
}

func remove(s Spec, routes ...string) Spec {
	s.Routes = slices.DeleteFunc(slices.Clone(s.Routes), func(r string) bool { return slices.Contains(routes, r) })
	rules := access.Rules{}
	for key, rule := range s.Rules {
		if !slices.Contains(routes, key) {
			rules[key] = rule
		}
	}
	s.Rules = rules
	return s
}

func TestMissingRoutes(t *testing.T) {
	text := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write([]byte("fine"))
	}
	more := func(a *ledger) {
		a.mux.HandleFunc("GET /forgotten/{x}", text)
		a.mux.HandleFunc("/export", text)
		a.rules["GET /forgotten/{x}"], a.rules["GET /export"], a.rules["HEAD /export"], a.rules["POST /export"] = access.Nobody, access.Nobody, access.Nobody, access.Nobody
	}
	missing := []string{"GET /forgotten/{x}", "/export", "GET /export", "HEAD /export", "POST /export"}
	const title, one = "guard serves 4 routes that Routes does not have", "guard serves 1 route that Routes does not have"
	lists := func(t *testing.T, r *report, prefix string) {
		t.Helper()
		want := "\n\tGET " + prefix + "/export\n\tHEAD " + prefix + "/export\n\tPOST " + prefix + "/export\n\tGET " + prefix + "/forgotten/{x}\n"
		if !strings.Contains(r.String(), want) {
			t.Errorf("got\n%s\nwant%s", r, want)
		}
	}
	const cannot = "guard serves these, as it names them. It sees other addresses than the attacks used"

	a, h := shared(t, more)
	params := map[string]Request{"GET /forgotten/{x}": {Params: Params{"x": "1"}}}
	with := func(s Spec) Spec {
		for k, v := range params {
			s.Requests[k] = v
		}
		return s
	}
	found(t, check(with(a.spec(h)))) // all are there
	r := check(remove(a.spec(h), missing...))
	found(t, r, title)
	lists(t, r, "")
	found(t, check(remove(with(a.spec(h)), "/export", "GET /export", "HEAD /export", "POST /export")), "guard serves 3 routes that Routes does not have")
	s := with(a.spec(h))
	s.Routes = append(slices.DeleteFunc(slices.Clone(s.Routes), func(r string) bool { return r == "/export" }), "GET /export", "HEAD /export", "POST /export")
	found(t, check(s)) // a route of every method, written as one for each rule
	s = remove(s, "HEAD /export")
	found(t, check(s), one)
	s = remove(with(a.spec(h)), "GET /forgotten/{x}")
	s.Requests = a.spec(h).Requests
	s.Routes, s.Rules["GET /forgotten/{y}"] = append(s.Routes, "GET /forgotten/{y}"), access.Nobody
	s.Requests["GET /forgotten/{y}"] = Request{Params: Params{"y": "1"}}
	found(t, check(s)) // another name for the same place

	// Both ways out lead to green.
	s = remove(a.spec(h), missing...)
	s.Routes = append(s.Routes, "GET /forgotten/{x}", "/export")
	s.LeftOut = []LeftOut{{Routes: []string{"GET /forgotten/{x}", "/export"}, Reason: "the router in front hides them"}}
	found(t, check(s))
	s.Rules = a.rules // with the shared list
	found(t, check(s))

	// Some routes of the application do not reach the guard.
	outer := http.NewServeMux()
	outer.HandleFunc("GET /healthz", text)
	outer.Handle("/", h)
	s = remove(a.spec(outer), missing...)
	s.Routes, s.Rules["GET /healthz"] = append(s.Routes, "GET /healthz"), access.Public
	r = check(s)
	found(t, r, title)
	lists(t, r, "")

	// Behind a prefix, with something else beside it.
	outer = http.NewServeMux()
	outer.HandleFunc("GET /healthz", text)
	outer.Handle("/app/", http.StripPrefix("/app", h))
	s = under(with(a.spec(outer)), "/app")
	s.Routes, s.Rules["GET /healthz"] = append(s.Routes, "GET /healthz"), access.Public
	found(t, check(s))
	s = under(remove(a.spec(outer), missing...), "/app")
	s.Routes, s.Rules["GET /healthz"] = append(s.Routes, "GET /healthz"), access.Public
	r = check(s)
	found(t, r, title)
	lists(t, r, "/app")

	// The same guard at two places, or addresses that something in front has changed: the names cannot
	// be compared, and the report says so.
	outer = http.NewServeMux()
	outer.Handle("/one/", http.StripPrefix("/one", h))
	outer.Handle("/two/", http.StripPrefix("/two", h))
	twice := under(remove(a.spec(outer), missing...), "/one")
	twice.Routes, twice.Rules["GET /two/me"] = append(twice.Routes, "GET /two/me"), a.rules["GET /me"]
	moved := under(remove(a.spec(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = r.Clone(r.Context())
		r.URL.Path = strings.Replace(strings.TrimPrefix(r.URL.Path, "/app"), "/konto", "/me", 1)
		h.ServeHTTP(w, r)
	})), missing...), "/app")
	moved.Routes, moved.Rules["GET /konto"] = append(moved.Routes, "GET /konto"), a.rules["GET /me"]
	for name, s := range map[string]Spec{"two places": twice, "another address": moved} {
		r := check(s)
		found(t, r)
		if !strings.Contains(r.String(), cannot) || !strings.Contains(r.String(), "\n  GET /forgotten/{x}\n") {
			t.Errorf("%s:\n%s", name, r)
		}
	}

	// Two guards: each on its own.
	b, i := shared(t, more)
	b.owner, b.text = a.owner, a.text
	outer = http.NewServeMux()
	outer.Handle("/one/", http.StripPrefix("/one", h))
	outer.Handle("/two/", http.StripPrefix("/two", i))
	s = under(with(a.spec(outer)), "/one")
	second := under(remove(a.spec(outer), "GET /forgotten/{x}"), "/two")
	s.Routes = append(s.Routes, second.Routes...)
	for k, v := range second.Rules {
		s.Rules[k] = v
	}
	for k, v := range second.Requests {
		s.Requests[k] = v
	}
	r = check(s)
	found(t, r, one)
	if !strings.Contains(r.String(), "\n\tGET /two/forgotten/{x}\n") {
		t.Errorf("got\n%s", r)
	}
	for _, prefix := range []string{"/one", "/two"} {
		s = remove(s, prefix+"/export", "GET "+prefix+"/export", "HEAD "+prefix+"/export", "POST "+prefix+"/export", "GET "+prefix+"/forgotten/{x}")
	}
	s.Requests = map[string]Request{}
	for _, prefix := range []string{"/one", "/two"} {
		s.Requests["POST "+prefix+"/entries/{id}"] = a.spec(h).Requests["POST /entries/{id}"]
	}
	found(t, check(s), title, title)

	// One inside the other: the outer one has one route for everything.
	var all route.Mux
	all.Handle("/{rest...}", h)
	rules := access.Rules{}
	for _, m := range []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"} {
		rules[m+" /{rest...}"] = access.Public
	}
	nested, err := guard.WithRules(&all, guard.Config{Rules: rules})
	if err != nil {
		t.Fatal(err)
	}
	r = check(remove(a.spec(nested), missing...))
	found(t, r, "guard serves 6 routes that Routes does not have", title)
	s = with(a.spec(nested))
	s.Routes, s.LeftOut = append(s.Routes, "/{rest...}"), []LeftOut{{Routes: []string{"/{rest...}"}, Reason: "the outer guard is only for the headers"}}
	found(t, check(s))
	s.Rules = access.Rules{} // with the shared list of both
	for _, list := range []access.Rules{rules, a.rules} {
		for k, v := range list {
			s.Rules[k] = v
		}
	}
	found(t, check(s))
}

// Two rules are the same only if everything in them is the same. Each field has a case here.
func TestCanonicalRule(t *testing.T) {
	base := func() access.Rule {
		return access.Rule{
			Grants: []access.Grant{
				{Who: access.WhoRole, Roles: []string{"a", "b"}},
				{Who: access.WhoOwner, Object: "note", WithRoles: []string{"a", "b"}},
			},
			Objects: []string{"note", "folder"}, Params: map[string]access.ParamRef{"id": {Object: "note", Key: "id"}},
		}
	}
	for name, change := range map[string]func(*access.Rule){
		"nothing":            func(*access.Rule) {},
		"order of grants":    func(r *access.Rule) { slices.Reverse(r.Grants) },
		"order of roles":     func(r *access.Rule) { slices.Reverse(r.Grants[0].Roles) },
		"order of WithRoles": func(r *access.Rule) { slices.Reverse(r.Grants[1].WithRoles) },
		"order of objects":   func(r *access.Rule) { slices.Reverse(r.Objects) },
	} {
		r := base()
		if change(&r); canonical(r) != canonical(base()) {
			t.Errorf("%s: got another text", name)
		}
	}
	seen := map[string]string{canonical(base()): "nothing"}
	for name, change := range map[string]func(*access.Rule){
		"Who":            func(r *access.Rule) { r.Grants[0].Who = access.WhoSignedIn },
		"Roles":          func(r *access.Rule) { r.Grants[0].Roles[1] = "c" },
		"Object":         func(r *access.Rule) { r.Grants[1].Object = "folder" },
		"Code":           func(r *access.Rule) { r.Grants[1].Code = "code" },
		"WithRoles":      func(r *access.Rule) { r.Grants[1].WithRoles[1] = "c" },
		"WithRoles, nil": func(r *access.Rule) { r.Grants[1].WithRoles = nil },
		"WithRoles, []":  func(r *access.Rule) { r.Grants[1].WithRoles = []string{} },
		"Objects":        func(r *access.Rule) { r.Objects = r.Objects[:1] },
		"Params":         func(r *access.Rule) { r.Params["id"] = access.ParamRef{Object: "folder", Key: "id"} },
		"Params, Key":    func(r *access.Rule) { r.Params["id"] = access.ParamRef{Object: "note", Key: "nr"} },
		"Params, name":   func(r *access.Rule) { r.Params = map[string]access.ParamRef{"nr": r.Params["id"]} },
		"Reveals":        func(r *access.Rule) { r.Reveals = true },
		"Grants":         func(r *access.Rule) { r.Grants = r.Grants[:1] },
	} {
		r := base()
		change(&r)
		if other, ok := seen[canonical(r)]; ok {
			t.Errorf("%s: the same text as %s", name, other)
		}
		seen[canonical(r)] = name
	}
	if n, m := reflect.TypeFor[access.Rule]().NumField(), reflect.TypeFor[access.Grant]().NumField(); n != 4 || m != 5 {
		t.Errorf("a rule has %d fields now, and a grant %d: compare each of them, and add a case", n, m)
	}
}

// Whether the names of a guard are those from outside depends on every address that it saw.
func TestPrefixOfGuard(t *testing.T) {
	const inside = "GET /me/{id}"
	type seen struct{ pattern, sent, seen string }
	for name, c := range map[string]struct {
		all  []seen
		want string // the outside name of the route, if it can be told
	}{
		"the same":                     {[]seen{{"/a", "/a", "/a"}, {"/b/{x}", "/b/c", "/b/c"}}, inside},
		"a prefix":                     {[]seen{{"/x/a", "/x/a", "/a"}, {"/x/{b}", "/x/b", "/b"}}, "GET /x/me/{id}"},
		"an encoded one":               {[]seen{{"GET /x y/{a}", "/x%20y/a%2Fb", "/a%2Fb"}}, "GET /x y/me/{id}"},
		"nothing is left":              {[]seen{{"/x", "/x", ""}, {"/x/a", "/x/a", "/a"}}, "GET /x/me/{id}"},
		"a placeholder":                {[]seen{{"/t/{tenant}/a", "/t/acme/a", "/a"}, {"/t/{tenant}/a", "/t/b%2Fc/a", "/a"}}, "GET /t/{tenant}/me/{id}"},
		"two names for one":            {[]seen{{"/t/{tenant}/a", "/t/acme/a", "/a"}, {"/t/{name}/b", "/t/acme/b", "/b"}}, "GET /t/{tenant}/me/{id}"},
		"one that is there twice":      {[]seen{{"/t/{id}/a", "/t/acme/a", "/a"}}, "GET /t/{id_before}/me/{id}"},
		"LoginCheck names a tenant":    {[]seen{{"login /t/acme/a", "/t/acme/a", "/a"}, {"/t/{tenant}/a", "/t/b/a", "/a"}, {"login /t/acme/a", "/t/acme/a", "/a"}}, "GET /t/{tenant}/me/{id}"},
		"only LoginCheck":              {[]seen{{"login /t/acme/a", "/t/acme/a", "/a"}}, "GET /t/acme/me/{id}"},
		"LoginCheck somewhere else":    {[]seen{{"login /x/a", "/x/a", "/a"}, {"/t/{tenant}/a", "/t/b/a", "/a"}}, ""},
		"LoginCheck with two prefixes": {[]seen{{"login /x/a", "/x/a", "/a"}, {"login /x/y/a", "/x/y/a", "/a"}}, ""},
		"another route names a tenant": {[]seen{{"/t/acme/a", "/t/acme/a", "/a"}, {"/t/{tenant}/a", "/t/b/a", "/a"}}, ""},
		"a rest":                       {[]seen{{"/x/{rest...}", "/x/y/a", "/a"}}, "GET /x/y/me/{id}"},
		"a slash at the end":           {[]seen{{"/x/", "/x/y%20z/a", "/a"}}, "GET /x/y%20z/me/{id}"},
		"a slash that stays encoded":   {[]seen{{"/x/", "/x/y%2Fz/a", "/a"}}, "GET /x/y%2Fz/me/{id}"},
		"a rest and a placeholder":     {[]seen{{"/{rest...}", "/t/b/a", "/a"}, {"/{rest...}", "/t/c/a", "/a"}, {"/t/{tenant}/a", "/t/acme/a", "/a"}}, ""},
		"one of them encoded":          {[]seen{{"/x%20y/a", "/x%20y/a", "/a"}, {"GET /x y/b", "/x%20y/b", "/b"}}, "GET /x%20y/me/{id}"},
		"a host":                       {[]seen{{"one.test/x/a", "/x/a", "/a"}}, "GET one.test/x/me/{id}"},
		"two hosts":                    {[]seen{{"one.test/x/a", "/x/a", "/a"}, {"two.test/x/a", "/x/a", "/a"}}, "GET /x/me/{id}"},

		"two rests":                  {[]seen{{"/{rest...}", "/t/b/a", "/a"}, {"/{rest...}", "/t/c/a", "/a"}}, ""},
		"another prefix later":       {[]seen{{"/a", "/a", "/a"}, {"/x/a", "/x/a", "/a"}}, ""},
		"another prefix first":       {[]seen{{"/x/a", "/x/a", "/a"}, {"/a", "/a", "/a"}, {"/a", "/a", "/a"}}, ""},
		"another address":            {[]seen{{"/x", "/x", "/a"}}, ""},
		"another address in between": {[]seen{{"/a", "/a", "/a"}, {"/x", "/x", "/y"}, {"/a", "/a", "/a"}}, ""},
		"nothing left, then another": {[]seen{{"/x", "/x", ""}, {"/x", "/x", "/a"}}, ""},
		"a slash is left out":        {[]seen{{"/x/", "/x/", ""}}, ""},
		"only the end is the same":   {[]seen{{"/xa", "/xa", "a"}}, ""},
		"without the slash":          {[]seen{{"/x/a", "/x/a", "a"}, {"/x/b", "/x/b", "b"}}, ""},
	} {
		g := &seam.Guard{Rules: map[string]access.Rule{inside: access.SignedIn}}
		var r report
		for _, one := range c.all {
			req := httptest.NewRequest("GET", "/", nil)
			req.URL.Path, req.URL.RawPath = "", ""
			if one.seen != "" {
				u, err := url.Parse(one.seen)
				if err != nil {
					t.Fatal(err)
				}
				req.URL = u
			}
			ctx, met := seam.Listen(t.Context())
			seam.Meet(req.WithContext(ctx), g)
			text, login := strings.CutPrefix(one.pattern, "login ")
			p, err := parsePattern(text)
			if err != nil {
				t.Fatal(err)
			}
			r.meet(p, one.sent, met, login)
		}
		got := ""
		if routes, ok := r.guards[0].routes(); ok {
			got = routes[0].String()
		}
		if len(r.guards) != 1 || got != c.want {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
}

// tenants is an application where the first part of an address names a tenant, and guard is behind it.
func tenants(h http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/t/{tenant}/", func(w http.ResponseWriter, r *http.Request) {
		http.StripPrefix("/t/"+r.PathValue("tenant"), h).ServeHTTP(w, r)
	})
	mux.HandleFunc("GET /whoami", func(w http.ResponseWriter, r *http.Request) {
		who, role, ok := strings.Cut(r.Header.Get("Authorization"), " ")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = fmt.Fprint(w, who+"-"+role+"@example.test")
	})
	return mux
}

func TestGuardOfTenants(t *testing.T) {
	const health = "GET /t/{tenant}/healthz"
	extra := func(a *ledger) {
		a.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = fmt.Fprint(w, "fine")
		})
		a.rules["GET /healthz"] = access.Public
	}
	for name, of := range map[string]func(owner string) string{
		"one tenant":      func(string) string { return "acme" },
		"two tenants":     func(owner string) string { return map[string]string{"ben": "beta"}[owner] + "co" },
		"with a space":    func(string) string { return "a b" },
		"with an escape":  func(string) string { return "a%20b" },
		"not only ASCII":  func(string) string { return "ácmé" },
		"like a pattern":  func(string) string { return "{x}" },
		"with a question": func(string) string { return "a?b" },
	} {
		t.Run(name, func(t *testing.T) {
			spec := func() (*ledger, Spec) {
				a, h := shared(t, extra)
				s := under(a.spec(tenants(h)), "/t/{tenant}")
				entry := s.Objects["entry"]
				create := entry.New
				entry.New = func(owner, marker string) (Params, error) {
					p, err := create(owner, marker)
					p["tenant"] = of(owner)
					return p, err
				}
				entry.Missing["tenant"] = of("anna")
				s.Objects["entry"] = entry
				for _, route := range []string{"GET /t/{tenant}/me", health} {
					s.Requests[route] = Request{Params: Params{"tenant": of("anna")}}
				}
				s.Routes, s.LoginCheck = append(s.Routes, "GET /whoami"), "GET /whoami"
				s.Rules["GET /whoami"] = access.SignedIn
				return a, s
			}
			_, s := spec()
			found(t, check(s)) // everything is there

			_, s = spec()
			s = remove(s, health)
			delete(s.Requests, health)
			r := check(s)
			found(t, r, "guard serves 1 route that Routes does not have")
			if !strings.Contains(r.String(), "\n\t"+health+"\n") {
				t.Errorf("got\n%s", r)
			}

			// The way out of the finding, and with the rule of the shared list.
			for _, rule := range []bool{false, true} {
				a, s := spec()
				s.LoginCheck = "GET /t/" + url.PathEscape(of("anna")) + "/me" // it cannot have a placeholder
				s.Routes, s.Rules[s.LoginCheck] = append(s.Routes, s.LoginCheck), a.rules["GET /me"]
				delete(s.Requests, health)
				if !rule {
					delete(s.Rules, health)
				}
				s.LeftOut = []LeftOut{{Routes: []string{health}, Reason: "a test"}}
				if r := check(s); len(r.leftRules) != map[bool]int{true: 1}[rule] {
					t.Errorf("got\n%s", r)
				} else {
					found(t, r)
				}
			}
			_, s = spec() // the LoginCheck does not pass guard
			s.LeftOut = []LeftOut{{Routes: []string{health}, Reason: "a test"}}
			r = check(s)
			found(t, r, health+": "+leftWithRule)
			if !strings.Contains(r.String(), "the request for LoginCheck did not pass that guard") {
				t.Errorf("got\n%s", r)
			}
			s.Rules[health] = access.SignedIn
			if r := check(s); r.findings[0].route+r.findings[0].title != health+"LeftOut names a route that has another rule in guard" {
				t.Errorf("got\n%s", r)
			}
		})
	}
}

// beside is an application where guard is behind /admin, and /{org}/extra is served by something else.
// http.ServeMux does not take this pair of patterns, and many routers do.
func beside(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if org, ok := strings.CutSuffix(r.URL.Path, "/extra"); ok && org != "/admin" {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			_, _ = fmt.Fprint(w, "fine")
			return
		}
		http.StripPrefix("/admin", h).ServeHTTP(w, r)
	})
}

// A route with a placeholder in front is not the route of guard, although it could serve its address.
func TestGuardBesidePlaceholder(t *testing.T) {
	const inside, outside, title = "GET /admin/extra", "GET /{org}/extra", "guard serves 1 route that Routes does not have"
	spec := func(rule access.Rule, routes ...string) Spec {
		a, h := shared(t, func(a *ledger) {
			a.mux.HandleFunc("GET /extra", func(w http.ResponseWriter, _ *http.Request) { _, _ = fmt.Fprint(w, "extra") })
			a.equal, a.rules["GET /extra"] = true, rule
		})
		s := remove(under(a.spec(beside(h)), "/admin"), inside)
		s.Routes = append(s.Routes, routes...)
		s.Requests[outside] = Request{Params: Params{"org": "acme"}}
		if !slices.Contains(routes, outside) {
			delete(s.Requests, outside)
		}
		return s
	}
	missing := func(r *report) {
		t.Helper()
		if !strings.Contains(r.String(), "\n\t"+inside+"\n") {
			t.Errorf("got\n%s", r)
		}
	}
	r := check(spec(access.SignedIn))
	found(t, r, title)
	missing(r)
	s := spec(access.SignedIn, outside)
	s.Rules[outside] = access.Public
	r = check(s)
	found(t, r, title)
	missing(r)
	s = spec(access.SignedIn, outside, inside)
	s.Rules[outside], s.Rules[inside] = access.Public, access.SignedIn
	found(t, check(s))

	left := func(s Spec, routes ...string) Spec {
		s.LeftOut = []LeftOut{{Routes: routes, Reason: "a test"}}
		for _, route := range routes {
			delete(s.Requests, route)
		}
		return s
	}
	// Left out without a rule, it says nothing about the route in guard.
	r = check(left(spec(access.SignedIn, outside), outside))
	found(t, r, title)
	missing(r)
	// With another rule, or by chance the same one, it is a mistake, as without guard.
	for _, rule := range []access.Rule{access.Public, access.SignedIn} {
		s = left(spec(access.SignedIn, outside), outside)
		s.Rules[outside] = rule
		if rule.Grants[0].Who == access.WhoAnyone { // it is attacked then, as without guard
			s.Requests[outside] = Request{Params: Params{"org": "acme"}}
		}
		r = check(s)
		found(t, r, outside+": "+leftWithRule, title)
		missing(r)
		if len(r.leftRules) > 0 {
			t.Errorf("nothing checks that rule:\n%s", r)
		}
	}
	// Each has its own rule: only the one that guard checks may be here.
	s = left(spec(access.SignedIn, outside, inside), inside)
	s.Requests[outside] = Request{Params: Params{"org": "acme"}}
	s.Rules[outside], s.Rules[inside] = access.Public, access.SignedIn
	r = check(s)
	if found(t, r); len(r.leftRules) != 1 || r.leftRules[0].route != inside {
		t.Errorf("got\n%s", r)
	}
	s.Rules[inside] = access.Public
	if r = check(s); r.findings[0].route+r.findings[0].title != inside+"LeftOut names a route that has another rule in guard" {
		t.Errorf("got\n%s", r)
	}
}

// A known limit: only LoginCheck passes guard, and names one tenant. Then nothing shows that a pattern
// with a placeholder is about the same routes. The way out is to name them as LoginCheck does.
func TestOnlyLoginCheckInGuard(t *testing.T) {
	const health, one = "GET /t/{tenant}/healthz", "GET /t/acme/healthz"
	spec := func(left string) Spec {
		a := newLedger(access.SignedIn)
		a.rules = access.Rules{"GET /me": a.rules["GET /me"], "GET /healthz": access.Public}
		a.mux = route.Mux{}
		a.mux.HandleFunc("GET /me", func(w http.ResponseWriter, r *http.Request) {
			u := guard.UserOf(r)
			_, _ = fmt.Fprint(w, u.ID+"-"+u.Roles[0]+"@example.test")
		})
		a.mux.HandleFunc("GET /healthz", func(http.ResponseWriter, *http.Request) {})
		a.noOwner = true
		h, err := a.start()
		if err != nil {
			t.Fatal(err)
		}
		s := a.spec(tenants(h))
		s.Objects, s.Requests, s.LoginCheck = nil, nil, "GET /t/acme/me"
		s.Routes = []string{s.LoginCheck, left}
		s.Rules = access.Rules{s.LoginCheck: a.rules["GET /me"], left: access.Public}
		s.LeftOut = []LeftOut{{Routes: []string{left}, Reason: "a test"}}
		return s
	}
	r := check(spec(health))
	found(t, r, health+": "+leftWithRule, "guard serves 1 route that Routes does not have")
	if !strings.Contains(r.String(), "or name the route as LoginCheck names it") {
		t.Errorf("got\n%s", r)
	}
	found(t, check(spec(one)))
}

// guard does not look at the host, and a router in front does.
func TestGuardBehindHosts(t *testing.T) {
	a, h := shared(t, func(a *ledger) {
		a.mux.HandleFunc("GET /healthz", func(http.ResponseWriter, *http.Request) {})
		a.rules["GET /healthz"] = access.Public
	})
	outer := http.NewServeMux()
	outer.Handle("one.test/", h)
	at := func(host string) Spec {
		s := a.spec(outer)
		out := s
		out.Routes, out.Rules, out.Requests = nil, access.Rules{}, map[string]Request{}
		name := func(key string) string { p, _ := parsePattern(key); p.host = host; return p.String() }
		for _, r := range s.Routes {
			out.Routes = append(out.Routes, name(r))
		}
		for k, v := range s.Rules {
			out.Rules[name(k)] = v
		}
		for k, v := range s.Requests {
			out.Requests[name(k)] = v
		}
		entry := s.Objects["entry"]
		entry.Read = name(entry.Read)
		out.Objects, out.LoginCheck = map[string]Object{"entry": entry}, name(s.LoginCheck)
		return out
	}
	const health = "GET one.test/healthz"
	s := at("one.test")
	s.LeftOut = []LeftOut{{Routes: []string{health}, Reason: "a test"}}
	r := check(s)
	if found(t, r); len(r.leftRules) != 1 {
		t.Errorf("got\n%s", r)
	}
	missing := func(s Spec) {
		t.Helper()
		r := check(s)
		found(t, r, "guard serves 1 route that Routes does not have")
		if !strings.Contains(r.String(), "\n\t"+health+"\n") {
			t.Errorf("got\n%s", r)
		}
	}
	missing(remove(at("one.test"), health))
	// On another host, it is another route. Without one, the request goes to localhost.
	for _, other := range []string{"GET two.test/healthz", "GET /healthz"} {
		outer.HandleFunc(other, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			_, _ = fmt.Fprint(w, "fine")
		})
		s := remove(at("one.test"), health)
		s.Routes, s.Rules[other] = append(s.Routes, other), access.Public
		missing(s)
	}
}

// A guard may look at the host itself.
func TestGuardWithHosts(t *testing.T) {
	const one = "GET one.test/me"
	for listed, want := range map[string]int{one: 0, "one.test/me": 0, "GET two.test/me": 1, "GET /me": 1} {
		r := &runner{spec: Spec{Routes: []string{listed}}, report: &report{guards: []*metGuard{
			{about: &seam.Guard{Rules: map[string]access.Rule{one: access.SignedIn}}, hosts: []string{"two.test"}, prefixes: []string{""}},
		}}}
		if r.compareRoutes(); len(r.report.findings) != want || want == 1 && !slices.Equal(r.report.findings[0].list, []string{one}) {
			t.Errorf("%s: got\n%s", listed, r.report)
		}
	}
}

// Two guards often share their Basics.
func TestOffOnce(t *testing.T) {
	off := []seam.Off{{Defence: "csrf", Route: "GET /a", Reason: "one"}, {Defence: "body", Reason: "two"}}
	r := report{guards: []*metGuard{{about: &seam.Guard{Offs: off}}, {about: &seam.Guard{Offs: append(off, seam.Off{Defence: "body", Reason: "three"})}}}}
	if got := r.switchedOff(); len(got) != 3 || got[2].Reason != "three" {
		t.Errorf("got %v", got)
	}
}

// What no other route serves is one route too, under each of its names.
func TestMissingRoutesFallback(t *testing.T) {
	_, h := shared(t, func(a *ledger) {
		a.mux.Handle("/", http.NotFoundHandler())
		a.rules["GET /"] = access.Nobody
	})
	for _, name := range []string{"/", "GET /", route.Fallback, "GET " + route.Fallback, "GET /{rest...}"} {
		a := newLedger(access.Owner("entry").WithRole("user"))
		a.rules["GET /all/{id}"] = access.AnyOf(access.Owner("entry").WithRole("user"), access.Roles("admin"))
		r := &runner{spec: a.spec(h), report: &report{}}
		r.spec.Routes = append(r.spec.Routes, name)
		r.check(t, "GET /me", h)
		r.compareRoutes()
		found(t, r.report)
	}
	// Behind a prefix, it serves only what is below that.
	r := &runner{spec: Spec{Routes: []string{"GET /app/me", "GET /app/entries/{id}", "POST /app/entries/{id}", "/app/all/{id}"}}, report: &report{}}
	r.check(t, "GET /app/me", http.StripPrefix("/app", h))
	r.compareRoutes()
	found(t, r.report, "guard serves 1 route that Routes does not have")
	if list := r.report.findings[0].list; !slices.Equal(list, []string{"GET /app/"}) {
		t.Errorf("got %q", list)
	}
	r.spec.Routes, r.report.findings = append(r.spec.Routes, "GET /app/"), nil
	r.compareRoutes()
	found(t, r.report)
	// It can be left out, with its rule.
	a, h := shared(t, func(a *ledger) {
		a.mux.Handle("/", http.NotFoundHandler())
		a.rules["GET /"] = access.Nobody
	})
	s := a.spec(h)
	s.LeftOut = []LeftOut{{Routes: []string{"/"}, Reason: "a test"}}
	found(t, check(s))
}

func (r *runner) check(t *testing.T, target string, h http.Handler) {
	t.Helper()
	method, address, _ := strings.Cut(target, " ")
	out := Handler(h).do(httptest.NewRequest(method, address, nil))
	p, err := parsePattern(target)
	if err != nil {
		t.Fatal(err)
	}
	r.report.meet(p, address, out.guard, false)
}

func TestLeftOutWithRule(t *testing.T) {
	const health = "GET /healthz"
	reached := 0
	start := func(rule access.Rule) (*ledger, http.Handler) {
		return shared(t, func(a *ledger) {
			a.mux.HandleFunc(health, func(http.ResponseWriter, *http.Request) { reached++ })
			a.mux.HandleFunc("/any", func(http.ResponseWriter, *http.Request) { reached++ })
			a.rules[health], a.rules["GET /any"], a.rules["POST /any"] = rule, access.Public, access.Roles("admin", "user")
		})
	}
	left := func(s Spec) Spec {
		s.LeftOut = []LeftOut{{Routes: []string{health, "/any"}, Reason: "TestHealth covers them"}}
		return s
	}
	a, h := start(access.Public)
	r := check(left(a.spec(h)))
	found(t, r)
	const want = "\nLeft out, as LeftOut says. These attacks say nothing about them:\n  TestHealth covers them\n    GET /healthz\n    /any\n" +
		"\nLeft out too, although they have a rule: guard checks the same one. No attack checked\nwhether it is right:\n" +
		"  GET /healthz: anyone\n  GET /any: anyone\n  POST /any: role admin, role user\n"
	if !strings.Contains(r.String(), want) || reached > 0 {
		t.Errorf("reached %d times\n%s", reached, r)
	}
	if len(a.rules) != 7 || a.rules[health].Grants == nil {
		t.Errorf("the rules of the test were changed: %v", a.rules)
	}

	// The same in another order is the same, and everything else is not.
	other := func(change func(access.Rules)) Spec {
		s := left(a.spec(h))
		s.Rules = access.Rules{}
		for k, v := range a.rules {
			s.Rules[k] = v
		}
		change(s.Rules)
		return s
	}
	found(t, check(other(func(r access.Rules) { r["POST /any"] = access.Roles("user", "admin") })))
	found(t, check(other(func(r access.Rules) { delete(r, health); delete(r, "GET /any"); delete(r, "POST /any") }))) // as it was always
	const differs = ": LeftOut names a route that has another rule in guard"
	for name, change := range map[string]func(access.Rules){
		"weaker in guard": func(r access.Rules) { r[health] = access.Roles("admin", "user") },
		"one more":        func(r access.Rules) { r[health] = access.AnyOf(access.Public, access.Roles("admin")) },
		"another object":  func(r access.Rules) { r[health] = access.Public.On("entry") },
		"reveals":         func(r access.Rules) { r[health] = access.Public.RevealsExistence() },
		"an unknown one": func(r access.Rules) {
			r[health] = access.Rule{Grants: []access.Grant{{Who: access.WhoAnyone}, {Who: "friend"}}}
		},
	} {
		if r := check(other(change)); !slices.ContainsFunc(r.findings, func(f *finding) bool { return f.route+": "+f.title == health+differs }) {
			t.Errorf("%s:\n%s", name, r)
		}
	}
	for name, change := range map[string]func(access.Rules){
		"one is missing":       func(r access.Rules) { delete(r, "POST /any") },
		"one of them is other": func(r access.Rules) { r["POST /any"] = access.Roles("admin") },
	} {
		if r := check(other(change)); !slices.ContainsFunc(r.findings, func(f *finding) bool { return f.route+": "+f.title == "/any"+differs }) {
			t.Errorf("%s:\n%s", name, r)
		}
	}

	// The guard has another route, or no rules at all: as it was always.
	bare := http.NewServeMux()
	bare.Handle("/", h)
	bare.HandleFunc("GET /beside", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
	})
	s := left(a.spec(bare))
	s.Routes, s.Rules = append(s.Routes, "GET /beside"), other(func(r access.Rules) { r["GET /beside"] = access.Public }).Rules
	s.LeftOut = append(s.LeftOut, LeftOut{Routes: []string{"GET /beside"}, Reason: "a test"})
	found(t, check(s), "GET /beside: "+leftWithRule)

	// Another guard has the same route, with another rule. The LoginCheck does not pass that one.
	b, i := start(access.Roles("admin"))
	b.owner, b.text = a.owner, a.text
	s = left(a.spec(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/entries/") {
			i.ServeHTTP(w, r)
			return
		}
		h.ServeHTTP(w, r)
	})))
	r = check(s)
	found(t, r, health+differs)
	if text := r.String(); strings.Contains(text, "  GET /healthz: anyone\n") || !strings.Contains(text, "  GET /any: anyone\n") {
		t.Errorf("only the other route has the same rule in both:\n%s", text)
	}
	// Later, the guard is behind a prefix.
	s = left(a.spec(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.StripPrefix(map[bool]string{true: "/entries"}[strings.HasPrefix(r.URL.Path, "/entries/entries")], h).ServeHTTP(w, r)
	})))
	s.Routes, s.Rules = append(s.Routes, "GET /entries/entries/{id}"), other(func(r access.Rules) { r["GET /entries/entries/{id}"] = r["GET /entries/{id}"] }).Rules
	r = check(s)
	found(t, r, health+": "+leftWithRule, "/any: "+leftWithRule)
	if !strings.Contains(r.String(), "no request shows that it is about this route") {
		t.Errorf("got\n%s", r)
	}

	// The guard is met too late to know its rules in time.
	late := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/me" {
			r = r.WithContext(t.Context()) // like a LoginCheck that another handler serves
		}
		h.ServeHTTP(w, r)
	})
	s = a.spec(late)
	s.LeftOut = []LeftOut{{Routes: []string{health}, Reason: "a test"}}
	s.Rules = other(func(r access.Rules) { delete(r, "GET /any"); delete(r, "POST /any") }).Rules
	s.LeftOut[0].Routes = append(s.LeftOut[0].Routes, "/any")
	r = check(s)
	if !slices.ContainsFunc(r.findings, func(f *finding) bool {
		return f.title == leftWithRule && strings.HasPrefix(f.evidence, "guard checks the same rule, and then it may be here. But the request for LoginCheck did not pass that guard")
	}) {
		t.Errorf("got\n%s", r)
	}
	delete(s.Rules, health) // one of the ways out
	found(t, check(s))
}

// The rule for GET is about the other route, and stays attacked.
func TestLeftOutBesideMethod(t *testing.T) {
	a, h := shared(t, func(a *ledger) {
		a.mux.HandleFunc("/any", func(http.ResponseWriter, *http.Request) { t.Error("LeftOut names this") })
		a.mux.HandleFunc("GET /any", func(w http.ResponseWriter, _ *http.Request) { _, _ = fmt.Fprint(w, "fine") })
		a.rules["GET /any"], a.rules["POST /any"] = access.SignedIn, access.Roles("admin")
		a.equal = true
	})
	s := a.spec(h)
	s.LeftOut = []LeftOut{{Routes: []string{"/any"}, Reason: "a test"}}
	r := check(s)
	if found(t, r); len(r.leftRules) != 1 || r.leftRules[0].route != "POST /any" || len(r.access["GET /any"]) == 0 {
		t.Errorf("got\n%s", r)
	}
}

func TestLeftOutWithRuleInSnapshot(t *testing.T) {
	inFolder(t)
	run := func(rule access.Rule, update string) *report {
		a, h := shared(t, func(a *ledger) {
			a.mux.HandleFunc("GET /healthz", func(http.ResponseWriter, *http.Request) {})
			a.rules["GET /healthz"] = rule
		})
		s := a.spec(h)
		s.LeftOut = []LeftOut{{Routes: []string{"GET /healthz"}, Reason: "TestHealth"}}
		s.Snapshot = snapFile
		t.Setenv(updateVar, update)
		return runWithFiles(t, s)
	}
	found(t, run(access.Roles("admin"), snapshotKind), "the snapshot was written")
	const want = "\n  \"rules_not_checked\": [\n    {\"route\": \"GET /healthz\", \"rule\": [\"role admin\"]}\n  ],\n  \"routes\": [\n"
	if text := readText(t, snapFile); !strings.Contains(text, want) {
		t.Errorf("got\n%s", text)
	}
	found(t, run(access.Roles("admin"), ""))
	r := run(access.Public, "")
	found(t, r, "GET /healthz: the permissions differ from the snapshot")
	for _, want := range []string{"- rule that no attack checked: role admin", "+ rule that no attack checked: anyone"} {
		if !strings.Contains(r.String(), want) {
			t.Errorf("the report lacks %q\n%s", want, r)
		}
	}
}

func init() {
	prove := func(rule access.Rule, proofs ...Proof) func(*testing.T) {
		return func(t *testing.T) {
			ProveRoutes(t, func(t *testing.T, off string) Spec {
				a, h := shared(t, func(a *ledger) { a.rules["GET /entries/{id}"], a.rules["POST /entries/{id}"] = rule, rule })
				trace := &Trace{}
				if off != "" {
					h = Without(t, h, trace, off)
				}
				s := a.spec(h)
				s.Trace = trace
				return s
			}, proofs...)
		}
	}
	add := func(name string, green bool, want, not []string, run func(*testing.T)) {
		c := proofCases["no proofs"] // for its type
		c.run, c.green, c.want, c.not = run, green, want, not
		proofCases[name] = c
	}
	const get, post, me, all = "GET /entries/{id}", "POST /entries/{id}", "GET /me", "GET /all/{id}"
	proof := func(defence string, routes ...string) Proof {
		return Proof{Defence: defence, Routes: routes, Runs: []string{defence}}
	}
	rest := func(routes ...string) Proof { return Proof{Unproven: "another proof", Routes: routes} }
	owner, unguarded := access.Owner("entry").WithRole("user"), []string{"UNGUARDED", "UNPROVEN", "nothing to take out", "no request got in"}
	add("guard, the owner", true, []string{"GUARDED  owner:", "GHX-ACCESS-04  " + get, "GHX-ACCESS-04  " + post, "GHX-ACCESS-04  " + all}, unguarded,
		prove(owner, proof("owner", get, post, all), rest(me)))
	add("guard, roles", true, []string{"GUARDED  roles:", get, post, all}, unguarded, prove(owner, proof("roles", get, post, all), rest(me)))
	add("guard, sign-in", false, []string{"UNPROVEN  sign-in: no attack reached the code in its place (sign-in)", "on:  " + get, `has taken out "sign-in", and no request got in because of that`},
		[]string{"UNGUARDED"}, prove(owner, proof("sign-in", get), rest(post, me, all)))
}

var runGuard = flag.String("run-guard", "", "run one application with Run, for TestRunNeedsSnapshot")

func TestRunGuardCase(t *testing.T) {
	if *runGuard == "" {
		t.Skip("only for TestRunNeedsSnapshot")
	}
	a, h := shared(t, nil)
	Run(t, a.spec(h))
}

// Run itself is red, and Prove does not ask.
func TestRunNeedsSnapshot(t *testing.T) {
	out, err := exec.Command(os.Args[0], "-test.run=^TestRunGuardCase$", "-run-guard=yes").CombinedOutput() // #nosec G204
	if err == nil || !strings.Contains(string(out), noSnapshot) || !strings.Contains(string(out), "0 broken, 1 inconclusive") {
		t.Errorf("%v\n%s", err, out)
	}
	Prove(t, func(t *testing.T, off string) Spec {
		a, h := shared(t, nil)
		if off != "" {
			h = Without(t, h, nil, off)
		}
		return a.spec(h)
	}, "owner", "roles")
}
