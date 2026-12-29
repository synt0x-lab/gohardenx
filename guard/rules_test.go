package guard_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/guard"
	"github.com/synt0x-lab/gohardenx/route"
)

// app has routes whose handlers only say that they were reached. The request says who sends it: the
// header User has an ID and the roles, separated by commas. Whoever is named at the start of an ID owns
// the object: "anna-1".
type app struct {
	mux     route.Mux
	reached []string // patterns
	as      []guard.User
	asked   atomic.Int64
	log     bytes.Buffer
	config  guard.Config
}

func newApp(rules access.Rules, routes ...string) *app {
	a := &app{}
	a.config = guard.Config{
		Rules: rules, Roles: []string{"user", "admin", "token"}, User: func(r *http.Request) (guard.User, error) {
			a.asked.Add(1)
			return userIn(r), nil
		},
		Owns: guard.Owns{"note": ownsByName}, Log: slog.New(slog.NewTextHandler(&a.log, nil)),
	}
	for _, p := range routes {
		a.mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			a.reached, a.as = append(a.reached, p), append(a.as, guard.UserOf(r))
			_, _ = io.WriteString(w, "reached")
		})
	}
	return a
}

func userIn(r *http.Request) guard.User {
	parts := strings.Split(r.Header.Get("User"), ",")
	return guard.User{ID: parts[0], Roles: parts[1:]}
}

func ownsByName(_ context.Context, u guard.User, id map[string]string) (bool, error) {
	for _, v := range id {
		if !strings.HasPrefix(v, u.ID+"-") {
			return false, nil
		}
	}
	return len(id) > 0, nil
}

func (a *app) start(t testing.TB) http.Handler {
	t.Helper()
	h, err := guard.WithRules(&a.mux, a.config)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// ask sends a request and says which handler it reached.
func (a *app) ask(h http.Handler, method, target, user string, header ...string) (*httptest.ResponseRecorder, string) {
	a.reached = nil
	rec := send(h, method, target, "", append([]string{"User", user}, header...)...)
	return rec, strings.Join(a.reached, " and ")
}

// branch is a part of a rule, in words of its own, so that the expected result does not come from access.
type branch struct {
	public, signedIn, owner bool
	roles                   []string // with owner: only those
}

func (b branch) rule() access.Rule {
	switch {
	case b.public:
		return access.Public
	case b.signedIn:
		return access.SignedIn
	case b.owner && b.roles != nil:
		return access.Owner("note").WithRole(b.roles...)
	case b.owner:
		return access.Owner("note")
	}
	return access.Roles(b.roles...)
}

// expected is the whole decision in simple words.
func expected(branches []branch, user string, roles []string, ownsAll bool) int {
	has := func(list []string) bool {
		return slices.ContainsFunc(list, func(s string) bool { return slices.Contains(roles, s) })
	}
	answer := 403
	for _, b := range branches {
		if b.public {
			return 200
		}
	}
	if user == "" {
		return 401
	}
	for _, b := range branches {
		switch {
		case b.signedIn, !b.owner && has(b.roles):
			return 200
		case b.owner && (b.roles == nil || has(b.roles)):
			if ownsAll {
				return 200
			}
			answer = 404
		}
	}
	return answer
}

func TestEveryCombination(t *testing.T) {
	parts := []branch{
		{public: true}, {signedIn: true}, {roles: []string{"admin"}}, {roles: []string{"user", "token"}},
		{owner: true}, {owner: true, roles: []string{"user"}}, {owner: true, roles: []string{"token", "admin"}},
	}
	users := []string{"", "anna", "anna,user", "anna,admin", "anna,token", "anna,user,token"}
	tried := map[int]int{}
	for set := 1; set < 1<<len(parts); set++ {
		var branches []branch
		var rules []access.Rule
		for i, b := range parts {
			if set>>i&1 == 1 {
				branches, rules = append(branches, b), append(rules, b.rule())
			}
		}
		if set%3 == 0 {
			slices.Reverse(rules) // the order must not matter
		}
		rule := access.AnyOf(rules...)
		owner := slices.ContainsFunc(branches, func(b branch) bool { return b.owner })
		public := slices.ContainsFunc(branches, func(b branch) bool { return b.public })
		if set%2 == 0 {
			rule = rule.RevealsExistence() // changes nothing
		}
		two := rule
		if owner {
			two = rule.Param("folder", "folder", "id")
		}
		a := newApp(access.Rules{"GET /notes/{id}": rule, "POST /notes/{id}": rule, "PUT /folders/{folder}/notes/{id}": two, "DELETE /any/{id}": rule},
			"GET /notes/{id}", "POST /notes/{id}", "PUT /folders/{folder}/notes/{id}", "/any/{id}")
		if !owner || public {
			delete(a.config.Owns, "note") // nobody asks for it
		} else {
			a.config.Owns["folder"] = ownsByName
		}
		h := a.start(t)
		for _, who := range users {
			name, list, _ := strings.Cut(who, ",")
			for _, c := range []struct {
				target, pattern string
				owns            bool
			}{
				{"GET /notes/anna-1", "GET /notes/{id}", true}, {"GET /notes/ben-1", "GET /notes/{id}", false}, {"GET /notes/9", "GET /notes/{id}", false},
				{"HEAD /notes/anna-1", "GET /notes/{id}", true}, {"HEAD /notes/ben-1", "GET /notes/{id}", false},
				{"POST /notes/anna-1", "POST /notes/{id}", true}, {"POST /notes/ben-1", "POST /notes/{id}", false},
				{"DELETE /any/anna-1", "/any/{id}", true}, {"DELETE /any/ben-1", "/any/{id}", false},
				{"PUT /folders/anna-1/notes/anna-2", "PUT /folders/{folder}/notes/{id}", true},
				{"PUT /folders/ben-1/notes/anna-2", "PUT /folders/{folder}/notes/{id}", false},
				{"PUT /folders/anna-1/notes/ben-2", "PUT /folders/{folder}/notes/{id}", false},
				{"PUT /folders/ben-1/notes/ben-2", "PUT /folders/{folder}/notes/{id}", false},
			} {
				method, address, _ := strings.Cut(c.target, " ")
				want := expected(branches, name, strings.Split(list, ","), c.owns)
				rec, reached := a.ask(h, method, address, who)
				if rec.Code != want || (reached == c.pattern) != (want == 200) || want != 200 && reached != "" {
					t.Fatalf("%+v: %s as %q: got %d and reached %q, want %d", branches, c.target, who, rec.Code, reached, want)
				}
				tried[want]++
			}
		}
		if a.log.Len() > 0 {
			t.Fatalf("%+v: log: %s", branches, &a.log)
		}
	}
	for _, status := range []int{200, 401, 403, 404} {
		if tried[status] < 50 {
			t.Errorf("only %d requests should get %d", tried[status], status)
		}
	}
}

// The answers for each rule, as the documentation of WithRules says.
func TestAnswers(t *testing.T) {
	a := newApp(access.Rules{
		"GET /public": access.Public, "GET /nobody": access.Nobody, "GET /in": access.SignedIn, "GET /admin": access.Roles("admin"),
		"GET /own/{id}": access.Owner("note"), "GET /token/{id}": access.Owner("note").WithRole("token"),
		"GET /either/{id}": access.AnyOf(access.Owner("note"), access.Roles("admin")), "PUT /all": access.SignedIn, "GET /all": access.Public,
	}, "GET /public", "GET /nobody", "GET /in", "GET /admin", "GET /own/{id}", "GET /token/{id}", "GET /either/{id}", "/all")
	h := a.start(t)
	for _, c := range []struct {
		target, user string
		status, asks int
	}{
		{"GET /public", "", 200, 0}, {"GET /public", "anna,user", 200, 0},
		{"GET /nobody", "", 404, 0}, {"GET /nobody", "root,admin", 404, 0},
		{"GET /in", "", 401, 1}, {"GET /in", "anna", 200, 1},
		{"GET /admin", "", 401, 1}, {"GET /admin", "anna,user", 403, 1}, {"GET /admin", "root,admin", 200, 1},
		{"GET /own/anna-1", "", 401, 1}, {"GET /own/anna-1", "anna", 200, 1}, {"GET /own/ben-1", "anna", 404, 1}, {"GET /own/1", "root,admin", 404, 1},
		{"GET /token/anna-1", "anna,user", 403, 1}, {"GET /token/ben-1", "anna,user", 403, 1}, {"GET /token/ben-1", "anna,token", 404, 1},
		{"GET /either/ben-1", "root,admin", 200, 1}, {"GET /either/ben-1", "anna,user", 404, 1},
		{"GET /all", "", 200, 0}, {"HEAD /all", "", 200, 0}, {"PUT /all", "", 401, 1}, {"POST /all", "root,admin", 405, 0}, {"OPTIONS /all", "", 405, 0},
		{"GET /none", "root,admin", 404, 0}, {"POST /public", "", 405, 0},
	} {
		method, address, _ := strings.Cut(c.target, " ")
		a.asked.Store(0)
		rec, reached := a.ask(h, method, address, c.user)
		if rec.Code != c.status || (reached != "") != (c.status == 200) || int(a.asked.Load()) != c.asks {
			t.Errorf("%s as %q: got %d, reached %q, asked %d times; want %d", c.target, c.user, rec.Code, reached, a.asked.Load(), c.status)
		}
		text := http.StatusText(c.status) + "\n"
		if c.status != 200 && c.target != "GET /none" && c.target != "POST /public" && rec.Body.String() != text {
			t.Errorf("%s: got the text %q", c.target, rec.Body)
		}
		if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("X-Frame-Options") != "DENY" {
			t.Errorf("%s: got the headers %v", c.target, rec.Header())
		}
		if allow := rec.Header().Get("Allow"); c.status == 405 && allow != map[bool]string{true: "GET, HEAD, PUT", false: "GET, HEAD"}[address == "/all"] {
			t.Errorf("%s: Allow is %q", c.target, allow)
		}
	}
	// The other defences look first.
	a.config = newApp(nil).config
	for name, c := range map[string]struct {
		header []string
		body   string
		status int
	}{"another site": {fromOutside, "", 403}, "too large": {nil, strings.Repeat("x", 1<<20+1), 413}} {
		b := newApp(access.Rules{"POST /own/{id}": access.Owner("note")}, "POST /own/{id}")
		if rec := send(b.start(t), "POST", "/own/anna-1", c.body, append([]string{"User", "anna"}, c.header...)...); rec.Code != c.status || len(b.reached) > 0 || b.asked.Load() > 0 {
			t.Errorf("%s: got %d", name, rec.Code)
		}
	}
}

// Byte for byte, with the headers. The server is a real one.
func TestForeignLikeMissing(t *testing.T) {
	for name, rule := range map[string]access.Rule{
		"owner": access.Owner("note"), "or a role": access.AnyOf(access.Owner("note").WithRole("user"), access.Roles("admin")),
		"revealed": access.Owner("note").RevealsExistence(),
	} {
		rules := access.Rules{}
		methods := []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}
		for _, m := range methods {
			rules[m+" /notes/{id}"] = rule
		}
		a := newApp(rules, "/notes/{id}")
		notes := map[string]string{"1": "anna", "2": "ben"}
		a.config.Owns["note"] = func(_ context.Context, u guard.User, id map[string]string) (bool, error) {
			owner, ok := notes[id["id"]]
			return ok && owner == u.ID, nil
		}
		srv := httptest.NewServer(a.start(t))
		for _, m := range methods {
			answer := func(id string) string {
				r, err := http.NewRequest(m, srv.URL+"/notes/"+id, strings.NewReader("text=x"))
				if err != nil {
					t.Fatal(err)
				}
				r.Header.Set("User", "anna,user")
				res, err := srv.Client().Do(r)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = res.Body.Close() }()
				res.Header.Del("Date")
				text, err := httputil.DumpResponse(res, true)
				if err != nil {
					t.Fatal(err)
				}
				return string(text)
			}
			if own, foreign, missing := answer("1"), answer("2"), answer("3"); foreign != missing || !strings.HasPrefix(foreign, "HTTP/1.1 404") || own == foreign {
				t.Errorf("%s, %s: got\n%s\nand\n%s", name, m, foreign, missing)
			}
		}
		srv.Close()
	}
}

func TestErrorsRefuse(t *testing.T) {
	const secret = "s3cr3t-of-the-database"
	for name, c := range map[string]struct {
		change func(*guard.Config)
		log    string
	}{
		"User fails": {func(c *guard.Config) {
			c.User = func(*http.Request) (guard.User, error) { return guard.User{ID: "anna"}, errors.New(secret) }
		}, "asking User: " + secret},
		"Owns fails": {func(c *guard.Config) {
			c.Owns["note"] = func(context.Context, guard.User, map[string]string) (bool, error) { return false, errors.New(secret) }
		}, `asking Owns about \"note\": ` + secret},
		"Owns fails and says yes": {func(c *guard.Config) {
			c.Owns["note"] = func(context.Context, guard.User, map[string]string) (bool, error) { return true, errors.New(secret) }
		}, `asking Owns about \"note\": ` + secret},
		"roles without an ID": {func(c *guard.Config) {
			c.User = func(*http.Request) (guard.User, error) { return guard.User{Roles: []string{"admin"}}, nil }
		}, "User returned roles without an ID"},
		"an unknown role": {func(c *guard.Config) {
			c.User = func(*http.Request) (guard.User, error) {
				return guard.User{ID: "anna", Roles: []string{"admin", "Admin"}}, nil
			}
		}, `User returned the role \"Admin\", which is neither in Roles nor in Limited`},
	} {
		a := newApp(access.Rules{"POST /notes/{id}": access.AnyOf(access.Owner("note"), access.Roles("admin"))}, "POST /notes/{id}")
		c.change(&a.config)
		rec := send(a.start(t), "POST", "/notes/anna-1?code=query-secret", "text=body-secret", "User", "anna,user", "Cookie", "session=cookie-secret", "Authorization", "Bearer token-secret")
		if rec.Code != 500 || len(a.reached) > 0 || rec.Body.String() != "Internal Server Error\n" {
			t.Errorf("%s: got %d %q, reached %v", name, rec.Code, rec.Body, a.reached)
		}
		text := a.log.String()
		if !strings.Contains(text, c.log) || !strings.Contains(text, `level=ERROR msg="guard: a request was refused because of an error" route="POST /notes/{id}" error=`) || strings.Count(text, "\n") != 1 {
			t.Errorf("%s: the log has %s", name, text)
		}
		for _, s := range []string{"query-secret", "body-secret", "cookie-secret", "token-secret", "anna-1"} {
			if strings.Contains(text, s) {
				t.Errorf("%s: the log has %s: %s", name, s, text)
			}
		}
	}
	// A refusal is no error.
	a := newApp(access.Rules{"GET /notes/{id}": access.Owner("note")}, "GET /notes/{id}")
	h := a.start(t)
	for _, u := range []string{"", "anna", "ben,user"} {
		a.ask(h, "GET", "/notes/x-1", u)
	}
	if a.log.Len() > 0 {
		t.Errorf("the log has %s", &a.log)
	}
}

// Without Config.Log, it is the logger of the program at that moment.
func TestDefaultLog(t *testing.T) {
	a := newApp(access.Rules{"GET /in": access.SignedIn}, "GET /in")
	clear(a.config.Owns)
	a.config.Log, a.config.User = nil, func(*http.Request) (guard.User, error) { return guard.User{}, errors.New("no database") }
	h := a.start(t)
	before := slog.Default()
	defer slog.SetDefault(before)
	slog.SetDefault(slog.New(slog.NewTextHandler(&a.log, nil)))
	if a.ask(h, "GET", "/in", ""); !strings.Contains(a.log.String(), "no database") {
		t.Errorf("the log has %s", &a.log)
	}
}

func TestPanicRefuses(t *testing.T) {
	for name, change := range map[string]func(*guard.Config){
		"User": func(c *guard.Config) { c.User = func(*http.Request) (guard.User, error) { panic("a mistake") } },
		"Owns": func(c *guard.Config) {
			c.Owns["note"] = func(context.Context, guard.User, map[string]string) (bool, error) { panic("a mistake") }
		},
	} {
		a := newApp(access.Rules{"GET /notes/{id}": access.Owner("note")}, "GET /notes/{id}")
		change(&a.config)
		srv := httptest.NewUnstartedServer(a.start(t))
		var log lockedBuffer
		srv.Config.ErrorLog = slog.NewLogLogger(slog.NewTextHandler(&log, nil), slog.LevelError)
		srv.Start()
		r, err := http.NewRequest("GET", srv.URL+"/notes/anna-1", nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("User", "anna")
		if res, err := srv.Client().Do(r); err == nil {
			_ = res.Body.Close()
			t.Errorf("%s: got %d", name, res.StatusCode)
		}
		srv.Close()
		if len(a.reached) > 0 || !strings.Contains(log.String(), "a mistake") {
			t.Errorf("%s: reached %v, and the log of the server has %s", name, a.reached, log.String())
		}
	}
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// Known limit: that the guard lets a request in does not mean that the object exists.
func TestAllowedButMissing(t *testing.T) {
	var mux route.Mux
	notes := map[string]string{"1": "anna"}
	mux.HandleFunc("GET /notes/{id}", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := notes[r.PathValue("id")]; !ok {
			http.Error(w, "the handler looked", http.StatusNotFound)
		}
	})
	h, err := guard.WithRules(&mux, guard.Config{
		Rules: access.Rules{"GET /notes/{id}": access.AnyOf(access.Owner("note"), access.Roles("admin"))}, Roles: []string{"admin"},
		User: func(r *http.Request) (guard.User, error) { return userIn(r), nil },
		Owns: guard.Owns{"note": func(_ context.Context, u guard.User, id map[string]string) (bool, error) {
			owner := notes[id["id"]]
			delete(notes, id["id"]) // somebody deletes it after the check
			return owner == u.ID, nil
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for address, user := range map[string]string{"/notes/1": "anna", "/notes/999": "root,admin"} {
		if rec := send(h, "GET", address, "", "User", user); rec.Body.String() != "the handler looked\n" {
			t.Errorf("%s as %s: got %d %q", address, user, rec.Code, rec.Body)
		}
	}
}

var overlapping = []string{
	"/", "GET /{$}", "GET /a/{x}", "GET /a/b", "POST /a/{x}", "/a/{x}/c", "GET /a/{x}/{y...}", "GET /files/", "GET /files/{path...}/", "HEAD /a/b",
	"/any", "GET /any", "DELETE /any/{id}", "GET api.example.com/a/{x}", "api.example.com/", "GET /a%2Fb", "GET /up/{$}", "GET /up/{rest...}",
}

// valid are those that ServeMux accepts together.
func valid(t testing.TB, list []string) []string {
	t.Helper()
	mux := http.NewServeMux()
	var out []string
	for _, p := range list {
		func() {
			defer func() {
				if recover() == nil {
					out = append(out, p)
				}
			}()
			mux.Handle(p, http.NotFoundHandler())
		}()
	}
	if len(out) < 15 {
		t.Fatalf("only %q are valid together", out)
	}
	return out
}

// methodsOf are rules for a route without a method.
var methodsOf = []string{"GET", "POST", "DELETE"}

// For every route in turn, only its rule lets requests in. The handler must be reached exactly where a
// plain http.ServeMux with the same routes finds this one.
func TestPatterns(t *testing.T) {
	routes := valid(t, overlapping)
	var plain http.ServeMux
	for _, p := range routes {
		plain.HandleFunc(p, func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("Reached", p) })
	}
	hits := map[string]int{}
	for _, open := range routes {
		rules := access.Rules{}
		for _, p := range routes {
			rule := access.Nobody
			if p == open {
				rule = access.Public
			}
			if strings.Contains(p, " ") {
				rules[p] = rule
				continue
			}
			for _, m := range methodsOf {
				if !slices.Contains(routes, m+" "+p) {
					rules[m+" "+p] = rule
				}
			}
		}
		a := newApp(rules, routes...)
		clear(a.config.Owns)
		h := a.start(t)
		for _, method := range []string{"GET", "HEAD", "POST", "DELETE", "PUT", "OPTIONS"} {
			for _, target := range []string{
				"/", "/a", "/a/", "/a/b", "/a/z", "/a/b/c", "/a/z/c", "/a/z/d/e", "/a%2Fb", "/a/b%2Fc", "/a/%62", "//a/b", "/a//b", "/a/./b", "/a/x/../b",
				"/a/%2e%2e/b", "/files", "/files/", "/files/a/b", "/files/a/", "/files/%2e%2e%2fa", "/any", "/any/", "/any/1", "/up", "/up/", "/up/1/2", "/none",
				"http://api.example.com/a/b", "http://api.example.com/", "http://api.example.com:8080/a/b", "http://API.example.com/a/b",
			} {
				want := send(&plain, method, target, "").Header().Get("Reached")
				if !strings.Contains(want, " ") && !slices.Contains(methodsOf, method) && method != "HEAD" {
					want = "" // the route has no rule for this method
				}
				if want != open {
					want = ""
				}
				if _, reached := a.ask(h, method, target, ""); reached != want {
					t.Errorf("open is %s: %s %s reached %q, want %q", open, method, target, reached, want)
				}
				if want != "" {
					hits[open]++
				}
			}
		}
	}
	for _, p := range routes {
		if hits[p] == 0 && p != "HEAD /a/b" {
			t.Errorf("no request of this test is for %s", p)
		}
	}
	if hits["HEAD /a/b"] == 0 && slices.Contains(routes, "HEAD /a/b") {
		t.Error("no request of this test is for HEAD /a/b")
	}
}

// The values that Owns gets are those that the handler reads, and an empty one is nobody's.
func TestValuesOfTheAddress(t *testing.T) {
	a := newApp(access.Rules{
		"GET /files/{path...}":      access.Owner("note"),
		"GET /p/{project}/n/{id}":   access.Owner("note").Param("project", "project", "key"),
		"GET /both/{project}/{id}":  access.Owner("note"),
		"GET /named/{noteID}":       access.Owner("note").Param("noteID", "note", "id"),
		"GET /shared/{x}/{note_id}": access.Owner("note").Param("x", "project", "key").Param("note_id", "note", "id"),
	}, "GET /files/{path...}", "GET /p/{project}/n/{id}", "GET /both/{project}/{id}", "GET /named/{noteID}", "GET /shared/{x}/{note_id}")
	type key struct{}
	var got []string
	for _, kind := range []string{"note", "project"} {
		a.config.Owns[kind] = func(ctx context.Context, u guard.User, id map[string]string) (bool, error) {
			got = append(got, fmt.Sprintf("%s %v %v %v", kind, id, u, ctx.Value(key{})))
			return true, nil
		}
	}
	h := a.start(t)
	for address, want := range map[string][]string{
		"/files/a/b%2Fc":        {"note map[path:a/b/c]"},
		"/files/%2e%2e%2fx":     {"note map[path:../x]"},
		"/files/":               nil,
		"/p/1/n/x%2Fy":          {"note map[id:x/y]", "project map[key:1]"},
		"/both/1/2":             {"note map[id:2 project:1]"},
		"/named/3":              {"note map[id:3]"},
		"/shared/4/5?note_id=6": {"note map[id:5]", "project map[key:4]"},
	} {
		got = nil
		r := httptest.NewRequest("GET", address, nil)
		r.Header.Set("User", "anna,user")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r.WithContext(context.WithValue(r.Context(), key{}, "of the request")))
		for i := range want {
			want[i] += " {anna [user]} of the request"
		}
		if !slices.Equal(got, want) || (rec.Code == 200) != (want != nil) || want == nil && rec.Code != 404 {
			t.Errorf("%s: got %d and %q, want %q", address, rec.Code, got, want)
		}
	}
}

// The type of Owns has a name, and a map with the type written out still fits.
func TestOwnsWrittenOut(t *testing.T) {
	long := map[string]func(context.Context, guard.User, map[string]string) (bool, error){"note": ownsByName}
	for name, config := range map[string]guard.Config{
		"a literal":  {Owns: map[string]func(context.Context, guard.User, map[string]string) (bool, error){"note": ownsByName}},
		"a variable": {Owns: long},
		"the name":   {Owns: guard.Owns{"note": ownsByName}},
	} {
		a := newApp(access.Rules{"GET /notes/{id}": access.Owner("note")}, "GET /notes/{id}")
		a.config.Owns = config.Owns
		h := a.start(t)
		own, _ := a.ask(h, "GET", "/notes/anna-1", "anna")
		other, _ := a.ask(h, "GET", "/notes/ben-1", "anna")
		if own.Code != 200 || other.Code != 404 {
			t.Errorf("%s: %d and %d", name, own.Code, other.Code)
		}
	}
}

// guard asks for every kind, and one that is not the user's is enough to refuse.
func TestEveryKind(t *testing.T) {
	for _, c := range []struct {
		first, second bool
		fails         string
		status        int
	}{{true, true, "", 200}, {true, false, "", 404}, {false, true, "", 404}, {false, false, "", 404}, {true, true, "folder", 500}, {true, true, "note", 500}} {
		a := newApp(access.Rules{"GET /f/{folder}/{id}": access.Owner("note").Param("folder", "folder", "id")}, "GET /f/{folder}/{id}")
		for kind, yes := range map[string]bool{"note": c.first, "folder": c.second} {
			a.config.Owns[kind] = func(context.Context, guard.User, map[string]string) (bool, error) {
				if c.fails == kind {
					return yes, errors.New("no database")
				}
				return yes, nil
			}
		}
		if rec, reached := a.ask(a.start(t), "GET", "/f/1/2", "anna"); rec.Code != c.status || (reached != "") != (c.status == 200) {
			t.Errorf("%+v: got %d", c, rec.Code)
		}
	}
}

func TestMuxIsTaken(t *testing.T) {
	panics := func(f func()) (text string) {
		defer func() { text = fmt.Sprint(recover()) }()
		f()
		return ""
	}
	check := func(t *testing.T, a *app) {
		t.Helper()
		rec, reached := a.ask(&a.mux, "GET", "/public", "root,admin")
		if rec.Code != 500 || reached != "" || rec.Body.String() != "Internal Server Error\n" {
			t.Errorf("the mux itself: got %d %q, reached %q", rec.Code, rec.Body, reached)
		}
		if got := panics(func() { a.mux.HandleFunc("GET /late", ok) }); got != "route: the Mux was given to guard.WithRules, so no route can be added: GET /late" {
			t.Errorf("a late route: got %q", got)
		}
		if got := a.mux.Routes(); !slices.Equal(got, []string{"GET /public"}) {
			t.Errorf("Routes: got %q", got)
		}
		h, err := guard.WithRules(&a.mux, a.config)
		if h != nil || err == nil || err.Error() != "guard: the application cannot start, 1 mistake:\n  the mux was given to WithRules before" {
			t.Errorf("the second time: got %v", err)
		}
	}
	quiet := slog.Default()
	defer slog.SetDefault(quiet)
	var log bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))

	a := newApp(access.Rules{"GET /public": access.Public}, "GET /public")
	clear(a.config.Owns)
	h := a.start(t)
	check(t, a)
	check(t, a)
	if rec, _ := a.ask(h, "GET", "/late", ""); rec.Code != 404 {
		t.Errorf("the late route: got %d", rec.Code)
	}
	if rec, _ := a.ask(h, "GET", "/public", ""); rec.Code != 200 {
		t.Errorf("the handler: got %d", rec.Code)
	}
	if text := log.String(); strings.Count(text, "\n") != 1 || !strings.Contains(text, "serve the handler that WithRules returned") {
		t.Errorf("the log has %s", text)
	}

	// Somebody may look at the error and go on all the same.
	a = newApp(nil, "GET /public")
	if h, err := guard.WithRules(&a.mux, a.config); h != nil || err == nil {
		t.Errorf("without a rule: got %v, %v", h, err)
	}
	check(t, a)
}

func TestLimitedRoles(t *testing.T) {
	const second, reads = "before the second factor", "read token"
	start := func(rule access.Rule) (*app, http.Handler, error) {
		a := newApp(access.Rules{"GET /notes/{id}": rule}, "GET /notes/{id}")
		a.config.Roles, a.config.Limited = []string{"user"}, []string{second, reads}
		if !slices.ContainsFunc(rule.Grants, func(g access.Grant) bool { return g.Who == access.WhoOwner }) {
			clear(a.config.Owns)
		}
		h, err := guard.WithRules(&a.mux, a.config)
		return a, h, err
	}
	for want, rule := range map[string]access.Rule{
		`GET /notes/{id}: SignedIn also lets the limited role "before the second factor" or "read token" in; name the roles with Roles`: access.SignedIn,
		`GET /notes/{id}: Owner also lets the limited role "before the second factor" or "read token" in; name the roles with WithRole`: access.AnyOf(access.Owner("note"), access.Roles("user"), access.Owner("note").WithRole("user")),
	} {
		if _, h, err := start(rule); h != nil || err == nil || !strings.HasSuffix(err.Error(), "1 mistake:\n  "+want) {
			t.Errorf("got %v\nwant %s", err, want)
		}
	}
	a, h, err := start(access.AnyOf(access.Owner("note").WithRole("user", reads), access.Roles(second)))
	if err != nil {
		t.Fatal(err)
	}
	for user, want := range map[string]int{"anna,user": 200, "anna," + reads: 200, "ben," + reads: 404, "ben," + second: 200, "anna": 403, "": 401} {
		if rec, _ := a.ask(h, "GET", "/notes/anna-1", user); rec.Code != want {
			t.Errorf("%q: got %d, want %d", user, rec.Code, want)
		}
	}
	if _, _, err := start(access.Public); err != nil {
		t.Errorf("a public page: %v", err)
	}

	// Known limit: if User gives such a login no role, SignedIn lets it in.
	a = newApp(access.Rules{"GET /in": access.SignedIn}, "GET /in")
	clear(a.config.Owns)
	if rec, _ := a.ask(a.start(t), "GET", "/in", "anna"); rec.Code != 200 {
		t.Errorf("a login without a role: got %d", rec.Code)
	}
}

func TestUserOf(t *testing.T) {
	a := newApp(access.Rules{"GET /public": access.Public, "GET /in": access.SignedIn}, "GET /public", "GET /in")
	clear(a.config.Owns)
	h := a.start(t)
	// Around a guard may be another one. Its user must not look like one that this guard has checked.
	around := newApp(access.Rules{"GET /{rest...}": access.SignedIn}, "GET /late")
	around.config.Rules["GET /late"] = access.Public
	around.mux.Handle("GET /{rest...}", h)
	clear(around.config.Owns)
	outer := around.start(t)
	for _, c := range []struct {
		h       http.Handler
		address string
		want    guard.User
	}{
		{h, "/public", guard.User{}}, {h, "/in", guard.User{ID: "anna", Roles: []string{"user"}}},
		{outer, "/public", guard.User{}}, {outer, "/in", guard.User{ID: "anna", Roles: []string{"user"}}},
	} {
		a.as = nil
		if a.ask(c.h, "GET", c.address, "anna,user"); len(a.as) != 1 || !reflect.DeepEqual(a.as[0], c.want) {
			t.Errorf("%s: got %+v, want %+v", c.address, a.as, c.want)
		}
	}
	if u := guard.UserOf(httptest.NewRequest("GET", "/", nil)); u.ID != "" || u.Roles != nil {
		t.Errorf("without WithRules: got %+v", u)
	}
}

// The handler gets the writer of the server, and a log in front sees the route.
func TestWriterStaysTheSame(t *testing.T) {
	var mux route.Mux
	var writer http.ResponseWriter
	mux.HandleFunc("GET /in/{id}", func(w http.ResponseWriter, _ *http.Request) {
		writer = w
		w.(http.Flusher).Flush()
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(time.Minute)); err != nil {
			t.Errorf("SetWriteDeadline: %v", err)
		}
	})
	mux.HandleFunc("GET /public", func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Errorf("Hijack: %v", err)
			return
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\n\r\n")
		_ = conn.Close()
	})
	var files []string
	mux.HandleFunc("POST /upload", func(_ http.ResponseWriter, r *http.Request) {
		if err := r.ParseMultipartForm(1); err != nil {
			t.Error(err)
			return
		}
		f, err := r.MultipartForm.File["f"][0].Open()
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = f.Close() }()
		if of, ok := f.(*os.File); ok {
			files = append(files, of.Name())
		}
	})
	h, err := guard.WithRules(&mux, guard.Config{
		Rules: access.Rules{"GET /in/{id}": access.SignedIn, "GET /public": access.Public, "POST /upload": access.SignedIn},
		User:  func(*http.Request) (guard.User, error) { return guard.User{ID: "anna"}, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	var given http.ResponseWriter
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		given = w
		h.ServeHTTP(w, r)
		seen = append(seen, r.Pattern+" "+r.PathValue("id"))
	}))
	get := func(address string) int {
		conn, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		_, _ = fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", address)
		res, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		return res.StatusCode
	}
	if got := get("/in/7"); got != 200 || writer != given {
		t.Errorf("got %d, and the writer is a %T", got, writer)
	}
	if got := get("/public"); got != 101 {
		t.Errorf("got %d", got)
	}
	var form bytes.Buffer
	m := multipart.NewWriter(&form)
	part, _ := m.CreateFormFile("f", "a.txt")
	_, _ = part.Write(bytes.Repeat([]byte("x"), 100<<10))
	_ = m.Close()
	res, err := srv.Client().Post(srv.URL+"/upload", m.FormDataContentType(), &form)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	srv.Close() // waits for the requests
	if want := []string{"GET /in/{id} 7", "GET /public ", "POST /upload "}; !slices.Equal(seen, want) {
		t.Errorf("a log in front saw %q, want %q", seen, want)
	}
	// The server deletes the files of a form that it knows.
	if len(files) != 1 {
		t.Fatalf("the upload was not in a file: %q", files)
	}
	if _, err := os.Stat(files[0]); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("%s is still there: %v", files[0], err)
	}
}

func TestOffWithRules(t *testing.T) {
	a := newApp(access.Rules{
		"POST /hooks/{name}": access.Public, "POST /hooks/settings": access.Public, "GET /own/{id}": access.Public, "GET /a": access.Public, "POST /up/{id}": access.Public,
		"GET /cached": access.Public,
	}, "POST /hooks/{name}", "POST /hooks/settings", "GET /own/{id}", "GET /a", "POST /up/{id}", "GET /cached")
	clear(a.config.Owns)
	a.config.Basics = guard.Basics{MaxBody: 1, MaxBodyOn: map[string]int64{"POST /up/{id}": 3}, HSTS: time.Hour, Off: []guard.Off{
		reason("csrf", "POST /hooks/{name}"), reason("headers", "GET /own/{id}"), reason("cache", "GET /cached"), reason("body", "POST /hooks/settings"),
	}}
	h := a.start(t)
	for target, status := range map[string]int{"/hooks/a": 200, "/hooks/a%2Fb": 200, "/hooks/settings": 403, "/up/1": 403} {
		if rec := send(h, "POST", target, "", fromOutside...); rec.Code != status {
			t.Errorf("%s from another site: got %d, want %d", target, rec.Code, status)
		}
	}
	for target, most := range map[string]int{"/hooks/a": 1, "/hooks/settings": 100, "/up/1": 3} {
		if rec := send(h, "POST", target, strings.Repeat("x", most)); rec.Code != 200 {
			t.Errorf("%s with %d bytes: got %d", target, most, rec.Code)
		}
		if rec := send(h, "POST", target, strings.Repeat("x", most+1)); most < 100 && rec.Code != 413 {
			t.Errorf("%s with %d bytes: got %d", target, most+1, rec.Code)
		}
	}
	// What was there before the guard comes back, and nothing else.
	front := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'none'")
		w.Header().Set("Cache-Control", "private")
		h.ServeHTTP(w, r)
	})
	for address, want := range map[string][]string{
		"/a":      {policy, "nosniff", "DENY", "same-origin", "max-age=3600", "no-store"},
		"/own/1":  {"default-src 'none'", "", "", "", "", "no-store"},
		"/cached": {policy, "nosniff", "DENY", "same-origin", "max-age=3600", "private"},
	} {
		var got []string
		rec := send(front, "GET", address, "")
		for _, name := range []string{"Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Strict-Transport-Security", "Cache-Control"} {
			got = append(got, rec.Header().Get(name))
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: got %q, want %q", address, got, want)
		}
	}
	if rec := send(h, "GET", "/own/1", ""); len(rec.Header()["X-Frame-Options"]) != 0 || len(rec.Header()) != 2 {
		t.Errorf("got the headers %v", rec.Header()) // Content-Type and Cache-Control
	}
}

func TestOffEverywhereWithRules(t *testing.T) {
	for defence, want := range map[string][]string{"headers": {"", "no-store"}, "cache": {"DENY", ""}} {
		a := newApp(access.Rules{"GET /a": access.Public}, "GET /a")
		clear(a.config.Owns)
		a.config.Basics.Off = []guard.Off{reason(defence, "")}
		h := a.start(t)
		for _, address := range []string{"/a", "/none"} {
			got := send(h, "GET", address, "").Header()
			if got.Get("X-Frame-Options") != want[0] || got.Get("Cache-Control") != want[1] {
				t.Errorf("without %s, %s: got %v", defence, address, got)
			}
		}
	}
}

// Allow names what the address really knows, also from the other route for it.
func TestAllow(t *testing.T) {
	a := newApp(access.Rules{"GET /x/{a}": access.Public, "PUT /x/{b}": access.Public, "POST /y": access.Public}, "GET /x/{a}", "/x/{b}", "/y")
	clear(a.config.Owns)
	h := a.start(t)
	for address, want := range map[string]string{"/x/1": "GET, HEAD, PUT", "/y": "POST"} {
		if rec := send(h, "DELETE", address, ""); rec.Code != 405 || rec.Header().Get("Allow") != want {
			t.Errorf("%s: got %d with %q, want %q", address, rec.Code, rec.Header().Get("Allow"), want)
		}
	}
}

// A role is this one, letter by letter, and no other that looks like it.
func TestRolesAreExact(t *testing.T) {
	a := newApp(access.Rules{"GET /in": access.Roles("admin"), "GET /own/{id}": access.Owner("note").WithRole("admin")}, "GET /in", "GET /own/{id}")
	a.config.Roles, a.config.Limited = []string{"admin", "Admin"}, []string{"admins", "admin ", "adm"}
	h := a.start(t)
	for role, want := range map[string]int{"admin": 200, "Admin": 403, "admins": 403, "admin ": 403, "adm": 403} {
		for _, address := range []string{"/in", "/own/anna-1"} {
			if rec, _ := a.ask(h, "GET", address, "anna,"+role); rec.Code != want {
				t.Errorf("%s as %q: got %d, want %d", address, role, rec.Code, want)
			}
		}
	}
}

func TestOffOwnerAndLink(t *testing.T) {
	a := newApp(access.Rules{
		"POST /move":       access.Owner("note").WithRole("user"),
		"GET /shared/{id}": access.Link("note", "code"),
		"GET /draft/{id}":  access.AnyOf(access.Owner("note"), access.Link("note", "code")),
	}, "POST /move", "GET /shared/{id}", "GET /draft/{id}")
	clear(a.config.Owns)
	a.config.Basics.Off = []guard.Off{reason("owner", "POST /move"), reason("link", "GET /shared/{id}"), reason("link", "GET /draft/{id}")}
	h := a.start(t)
	for _, c := range []struct {
		target, user string
		status, asks int
	}{
		{"POST /move", "", 401, 1}, {"POST /move", "anna,token", 403, 1}, {"POST /move", "anna,user", 200, 1},
		{"GET /shared/1", "", 200, 0}, {"GET /shared/1", "anna", 200, 0},
		{"GET /draft/1", "", 200, 1}, {"GET /draft/1", "anna,user", 200, 1}, {"GET /draft/1", "anna,unknown", 500, 1},
	} {
		method, address, _ := strings.Cut(c.target, " ")
		a.as = nil
		a.asked.Store(0)
		rec, _ := a.ask(h, method, address, c.user)
		if rec.Code != c.status || int(a.asked.Load()) != c.asks {
			t.Errorf("%s as %q: got %d, asked %d times", c.target, c.user, rec.Code, a.asked.Load())
		}
		if name, _, _ := strings.Cut(c.user, ","); c.status == 200 && c.asks == 1 && a.as[0].ID != name {
			t.Errorf("%s as %q: UserOf is %+v", c.target, c.user, a.as[0])
		}
	}
}

// The answers to refusals come from Refuse, and it does not learn why.
func TestRefuseWithRules(t *testing.T) {
	a := newApp(access.Rules{"GET /in": access.SignedIn, "GET /admin": access.Roles("admin"), "GET /nobody": access.Nobody}, "/in", "GET /admin", "GET /nobody")
	clear(a.config.Owns)
	a.config.Basics.Refuse = func(w http.ResponseWriter, r *http.Request, status int) {
		if status == http.StatusUnauthorized {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		w.WriteHeader(status)
		_, _ = fmt.Fprintf(w, "own page for %d", status)
	}
	h := a.start(t)
	for _, c := range []struct{ target, user, want string }{
		{"GET /in", "", "303 /login"}, {"GET /admin", "anna", "403 own page for 403"}, {"GET /nobody", "anna", "404 own page for 404"},
		{"POST /in", "", "405 own page for 405"}, {"GET /in", "anna,unknown", "500 own page for 500"}, {"GET /none", "", "404 404 page not found\n"},
	} {
		method, address, _ := strings.Cut(c.target, " ")
		rec, _ := a.ask(h, method, address, c.user)
		got := fmt.Sprint(rec.Code, " ", rec.Body)
		if rec.Code == 303 {
			got = "303 " + rec.Header().Get("Location")
		}
		if got != c.want {
			t.Errorf("%s: got %q, want %q", c.target, got, c.want)
		}
	}
}

// With this setting, ServeMux reads patterns as before Go 1.22. Then nothing must be open.
func TestOldMux(t *testing.T) {
	if os.Getenv("OLD_MUX") == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestOldMux$", "-test.v") // #nosec G204
		cmd.Env = append(os.Environ(), "OLD_MUX=1", "GODEBUG=httpmuxgo121=1")
		if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "--- PASS: TestOldMux") {
			t.Errorf("%v\n%s", err, out)
		}
		return
	}
	a := newApp(access.Rules{"GET /in": access.SignedIn, "GET /notes/{id}": access.Owner("note"), "GET /all/{id}": access.Owner("note"), "GET /plain": access.Roles("admin")},
		"GET /in", "GET /notes/{id}", "/all/{id}", "/plain")
	h := a.start(t)
	for _, address := range []string{"/in", "/notes/anna-1", "/all/anna-1", "/all/%7Bid%7D", "/plain"} {
		if rec, reached := a.ask(h, "GET", address, "anna,user"); reached != "" {
			t.Errorf("%s: got %d and reached %s", address, rec.Code, reached)
		}
	}
	if _, reached := a.ask(h, "GET", "/plain", "root,admin"); reached != "/plain" {
		t.Error("this test does not run with the old patterns")
	}
}

func TestStartErrorsOfRules(t *testing.T) {
	const at = "GET /notes/{id}"
	one := func(r access.Rule) access.Rules { return access.Rules{at: r} }
	grant := func(g access.Grant) access.Rules {
		return one(access.Rule{Grants: []access.Grant{g}, Objects: []string{"note"}})
	}
	off := func(list ...guard.Off) func(*guard.Config) {
		return func(c *guard.Config) { c.Basics.Off = list }
	}
	noOwns := func(c *guard.Config) { c.Owns = nil }
	both := func(f ...func(*guard.Config)) func(*guard.Config) {
		return func(c *guard.Config) {
			for _, g := range f {
				g(c)
			}
		}
	}
	for name, c := range map[string]struct {
		routes []string // GET /notes/{id} if nil
		rules  access.Rules
		change func(*guard.Config)
		want   string // each mistake on a line; empty: it starts
	}{
		"right":                  {rules: one(access.Owner("note"))},
		"right, and other forms": {rules: access.Rules{"GET \t/notes/{id}": access.Owner("note")}},
		"no rule":                {routes: []string{at, "GET /export"}, rules: one(access.Owner("note")), want: "GET /export: no rule says who may use it"},
		"no rule, every method": {routes: []string{at, "/export"}, rules: one(access.Owner("note")),
			want: `/export: no rule says who may use it; it serves every method, so write one rule for each, such as "GET /export"`},
		"no route":               {rules: access.Rules{at: access.Owner("note"), "GET /notse/{id}": access.Owner("note")}, want: "GET /notse/{id}: the rule has no route"},
		"another method":         {rules: access.Rules{at: access.Owner("note"), "POST /notes/{id}": access.Owner("note")}, want: "POST /notes/{id}: the rule has no route"},
		"another name":           {rules: access.Rules{"GET /notes/{note}": access.Owner("note")}, want: "GET /notes/{id}: no rule says who may use it\nGET /notes/{note}: the rule has no route"},
		"HEAD of a GET":          {rules: access.Rules{at: access.Owner("note"), "HEAD /notes/{id}": access.Owner("note")}, want: "HEAD /notes/{id}: the rule has no route"},
		"the fallback of a test": {rules: access.Rules{at: access.Owner("note"), "GET " + route.Fallback: access.Nobody}, want: "GET / (fallback): the rule has no route"},
		"no method":              {rules: access.Rules{at: access.Owner("note"), "/export": access.Public}, want: `/export: the rule names no method; write one rule for each, such as "GET /export"`},
		"two rules":              {rules: access.Rules{at: access.Owner("note"), "GET  /notes/{id}": access.Public}, want: "GET /notes/{id}: there are two rules for it"},
		"never used": {routes: []string{at, "GET /x/{a}", "/x/{b}"}, rules: access.Rules{at: access.Owner("note"), "GET /x/{a}": access.Public, "GET /x/{b}": access.Nobody},
			want: "GET /x/{b}: the rule would never be used, because the route GET /x/{a} serves these requests"},
		"never used, HEAD": {routes: []string{at, "GET /x/", "/x/{rest...}"}, rules: access.Rules{at: access.Owner("note"), "GET /x/": access.Public, "HEAD /x/{rest...}": access.Nobody},
			want: "HEAD /x/{rest...}: the rule would never be used, because the route GET /x/ serves these requests"},
		"another shape": {routes: []string{at, "GET /x/{$}", "/x/", "GET /y/b", "/y/{b}", "GET /z/{$}", "/z/{b}"},
			rules: access.Rules{at: access.Owner("note"), "GET /x/{$}": access.Public, "GET /x/": access.Nobody, "GET /y/b": access.Public, "GET /y/{b}": access.Nobody,
				"GET /z/{$}": access.Public, "GET /z/{b}": access.Nobody}},

		"empty":           {rules: one(access.Rule{}), change: noOwns, want: at + ": the rule is empty, so it lets nobody in; if that is right, use access.Nobody"},
		"only an object":  {rules: one(access.Rule{}.On("note")), change: noOwns, want: at + ": the rule is empty, so it lets nobody in; if that is right, use access.Nobody"},
		"Nobody and more": {rules: one(access.AnyOf(access.Nobody, access.Public)), change: noOwns, want: at + ": Nobody is combined with something else"},
		"Nobody.On":       {rules: one(access.Nobody.On("note")), change: noOwns, want: at + ": Nobody is combined with something else"},
		"Nobody.Param":    {rules: one(access.Nobody.Param("id", "note", "id")), change: noOwns, want: at + ": Nobody is combined with something else"},
		"Nobody.Reveals":  {rules: one(access.Nobody.RevealsExistence()), change: noOwns, want: at + ": Nobody is combined with something else"},
		"unknown grant":   {rules: grant(access.Grant{Who: "friend"}), change: noOwns, want: at + `: the grant "friend" is unknown`},
		"no grant":        {rules: grant(access.Grant{}), change: noOwns, want: at + `: the grant "" is unknown`},
		"unknown and right": {rules: one(access.AnyOf(access.Owner("note"), access.Rule{Grants: []access.Grant{{Who: "friend"}}})),
			want: at + `: the grant "friend" is unknown`},
		"no role":                {rules: one(access.Roles()), change: noOwns, want: at + ": Roles names no role"},
		"an empty role":          {rules: one(access.Roles("admin", "")), change: noOwns, want: at + ": Roles has an empty role"},
		"an unknown role":        {rules: one(access.Roles("amdin")), change: noOwns, want: at + `: the role "amdin" is neither in Roles nor in Limited`},
		"WithRole without one":   {rules: one(access.Owner("note").WithRole()), want: at + ": WithRole names no role"},
		"WithRole, an empty one": {rules: one(access.Owner("note").WithRole("")), want: at + ": WithRole has an empty role"},
		"WithRole, unknown":      {rules: one(access.Owner("note").WithRole("amdin")), want: at + `: the role "amdin" is neither in Roles nor in Limited`},
		"WithRole alone":         {rules: one(access.Roles("admin").WithRole("user")), change: noOwns, want: at + ": WithRole is used without Owner"},
		"WithRole on SignedIn":   {rules: one(access.SignedIn.WithRole("user")), change: noOwns, want: at + ": WithRole is used without Owner"},

		"another kind": {rules: one(access.Owner("note").On("user")), want: at + ": a rule with Owner must be about exactly one kind of object; name others with Param"},
		"no kind": {rules: one(access.Owner("")), change: noOwns, want: at + ": Owns has no function for \"\"\n" + at + ": a kind of object has no name\n" +
			at + ": a rule with Owner must be about exactly one kind of object; name others with Param"},
		"On without a name":    {rules: one(access.SignedIn.On("")), change: noOwns, want: at + ": a kind of object has no name"},
		"Param without a key":  {rules: one(access.SignedIn.Param("id", "note", "")), change: noOwns, want: at + `: Param "id" needs an object and a key`},
		"Param without a kind": {rules: one(access.SignedIn.Param("id", "", "id")), change: noOwns, want: at + `: Param "id" needs an object and a key`},
		"Param for nothing": {rules: one(access.Owner("note").Param("folder", "note", "folder")),
			want: at + `: Param names "folder", and the address has no such placeholder, so guard cannot see that object; check it in the handler, and say so with Off "owner" on this route`},
		"one value twice": {routes: []string{"GET /a/{id}/{same}"}, rules: access.Rules{"GET /a/{id}/{same}": access.Owner("note").Param("same", "note", "id")},
			want: `GET /a/{id}/{same}: the placeholders "id" and "same" are both the value "id" of "note"`},
		"no Owns":     {rules: one(access.Owner("note")), change: noOwns, want: at + `: Owns has no function for "note"`},
		"a nil Owns":  {rules: one(access.Owner("note")), change: func(c *guard.Config) { c.Owns["note"] = nil }, want: at + `: Owns has no function for "note"`},
		"Owns unused": {rules: one(access.Owner("note")), change: func(c *guard.Config) { c.Owns["nota"] = ownsByName }, want: `Owns has a function for "nota", and no rule asks for it`},
		"no ID": {routes: []string{"GET /mine"}, rules: access.Rules{"GET /mine": access.Owner("note")}, change: noOwns,
			want: `GET /mine: the address does not say which "note" it is about; check the owner in the handler, and say so with Off "owner" on this route`},
		"only the ID of another": {rules: one(access.Owner("folder").Param("id", "note", "id")),
			want: at + `: the address does not say which "folder" it is about; check the owner in the handler, and say so with Off "owner" on this route`},
		"the rest has no name": {routes: []string{"GET /files/"}, rules: access.Rules{"GET /files/": access.Owner("note")}, change: noOwns,
			want: `GET /files/: the rest of the address has no name, so guard cannot tell whose object it is; write "GET /files/{path...}"`},
		"the exact folder": {routes: []string{"GET /files/{$}"}, rules: access.Rules{"GET /files/{$}": access.Owner("note")}, change: noOwns,
			want: `GET /files/{$}: the address does not say which "note" it is about; check the owner in the handler, and say so with Off "owner" on this route`},

		"Link": {rules: one(access.Link("note", "code")), change: noOwns,
			want: at + `: guard cannot check the code of a Link; do it in the handler, and say so with Off "link" on this route`},
		"Link and Public": {rules: one(access.AnyOf(access.Link("note", "code"), access.Public)), change: both(noOwns, off(reason("link", at))),
			want: at + ": Public is combined with Link, so the code protects nothing"},
		"Link without a code": {rules: one(access.Link("note", " ")), change: both(noOwns, off(reason("link", at))), want: at + ": Link names no code"},
		"two codes":           {rules: one(access.AnyOf(access.Link("note", "a"), access.Link("note", "b"))), change: both(noOwns, off(reason("link", at))), want: at + ": the rule has two different codes"},
		"Link, another kind":  {rules: one(access.Link("note", "a").On("user")), change: both(noOwns, off(reason("link", at))), want: at + ": a rule with Link must be about exactly one kind of object; name others with Param"},

		"a mux inside": {want: at + ": the handler is a mux of its own, whose routes have no rules; register them on this one\nGET /x/: the handler is a mux of its own, whose routes have no rules; register them on this one"},
		"no routes":    {routes: []string{}, change: noOwns, want: "the mux has no routes"},
		"no User":      {rules: one(access.Owner("note")), change: func(c *guard.Config) { c.User = nil }, want: "User is missing, and the rules need to know who sent a request"},
		"no User, and nobody asks": {routes: []string{at, "GET /none"}, rules: access.Rules{at: access.Public, "GET /none": access.Nobody},
			change: both(noOwns, func(c *guard.Config) { c.User = nil })},
		"roles twice": {rules: one(access.Owner("note").WithRole("user")), change: func(c *guard.Config) { c.Roles, c.Limited = []string{"user", "", "user"}, []string{"user"} },
			want: "Roles and Limited: \"user\" is there twice\nRoles and Limited: \"user\" is there twice\nRoles or Limited has an empty role"},

		"Off, right": {rules: one(access.Owner("note")), change: both(noOwns, off(reason("owner", "GET  /notes/{id}"), reason("cache", at), reason("csrf", "")))},
		"Off, no route": {rules: one(access.Owner("note")), change: off(reason("cache", "GET /notes/1"), reason("cache", "/notes/{id}")),
			want: "Off \"cache\" on \"GET /notes/1\": Rules has no such route\nOff \"cache\" on \"/notes/{id}\": a route needs a method, as in Rules"},
		"Off, everywhere": {rules: one(access.Owner("note")), change: off(reason("owner", ""), reason("link", "")),
			want: "Off \"link\": it needs a Route; everywhere it cannot be switched off\nOff \"owner\": it needs a Route; everywhere it cannot be switched off"},
		"Off, permissions": {rules: one(access.Owner("note")), change: off(reason("roles", at), reason("sign-in", "")),
			want: "Off \"roles\" on \"GET /notes/{id}\": it cannot be switched off; a page that everybody may open has the rule access.Public\nOff \"sign-in\": it cannot be switched off; a page that everybody may open has the rule access.Public"},
		"Off, unknown":   {rules: one(access.Owner("note")), change: off(reason("crsf", at)), want: `Off "crsf" on "GET /notes/{id}": there is no such defence; there are headers, cache, host, csrf, body, time, owner and link`},
		"Off, a GET":     {rules: one(access.Owner("note")), change: off(reason("csrf", at)), want: `Off "csrf" on "GET /notes/{id}": the check lets every GET pass anyway`},
		"Off, no reason": {rules: one(access.Owner("note")), change: off(guard.Off{Defence: "cache", Route: at}), want: `Off "cache" on "GET /notes/{id}": the Reason is missing`},
		"Off, twice":     {rules: one(access.Owner("note")), change: off(reason("cache", at), reason("cache", "GET  /notes/{id}")), want: `Off "cache" on "GET  /notes/{id}": it is there twice`},
		"Off, no Owner":  {rules: one(access.SignedIn), change: both(noOwns, off(reason("owner", at))), want: at + `: Off "owner" has no effect, because the rule has no Owner`},
		"Off, no Link":   {rules: one(access.Owner("note")), change: off(reason("link", at)), want: at + `: Off "link" has no effect, because the rule has no Link`},
		"Off, both": {rules: one(access.AnyOf(access.Owner("note"), access.Link("note", "code"))), change: both(noOwns, off(reason("owner", at), reason("link", at))),
			want: at + `: Off "owner" has no effect, because the handler checks the whole rule of a Link`},
		"MaxBodyOn": {rules: one(access.Owner("note")), change: func(c *guard.Config) {
			c.Basics.MaxBodyOn = map[string]int64{at: 1, "GET  /notes/{id}": 2, "GET /x": 1, "/notes/{id}": 1, "POST /y": 0}
		}, want: "MaxBodyOn \"/notes/{id}\": a route needs a method, as in Rules\nMaxBodyOn \"GET /notes/{id}\": it is there twice\nMaxBodyOn \"GET /x\": Rules has no such route\n" +
			"MaxBodyOn \"POST /y\": Rules has no such route\nMaxBodyOn \"POST /y\": the limit must be more than 0"},
		"MaxBodyOn and Off": {rules: one(access.Owner("note")), change: func(c *guard.Config) {
			c.Basics = guard.Basics{MaxBodyOn: map[string]int64{at: 1}, Off: []guard.Off{reason("body", "GET  /notes/{id}")}}
		}, want: `Off "body" on "GET  /notes/{id}": MaxBodyOn has a limit for the same route`},
		"Basics": {rules: one(access.Owner("note")), change: func(c *guard.Config) { c.Basics.MaxBody = -1 }, want: "MaxBody is negative"},
	} {
		if c.routes == nil {
			c.routes = []string{at}
		}
		a := newApp(c.rules, c.routes...)
		if name == "a mux inside" {
			a = newApp(access.Rules{at: access.Owner("note"), "GET /x/": access.Public})
			a.mux.Handle(at, http.NewServeMux())
			a.mux.Handle("GET /x/", &route.Mux{})
		}
		if c.change != nil {
			c.change(&a.config)
		}
		h, err := guard.WithRules(&a.mux, a.config)
		if c.want == "" {
			if h == nil || err != nil {
				t.Errorf("%s: got %v", name, err)
			}
			continue
		}
		if h != nil || err == nil {
			t.Errorf("%s: it started", name)
			continue
		}
		_, got, _ := strings.Cut(err.Error(), ":\n  ")
		lines, want := strings.Split(got, "\n  "), strings.Split(c.want, "\n")
		slices.Sort(lines)
		slices.Sort(want)
		if !slices.Equal(lines, want) {
			t.Errorf("%s: got\n%s\nwant\n%s", name, got, c.want)
		}
	}

	if h, err := guard.WithRules(nil, guard.Config{}); h != nil || err == nil || err.Error() != "guard: the application cannot start, 1 mistake:\n  there is no mux" {
		t.Errorf("without a mux: got %v", err)
	}

	// All at once, in the order of the routes, then what is not about one route.
	a := newApp(access.Rules{at: access.Owner("nota"), "GET /account": access.SignedIn, "GET /notse/{id}": access.Public},
		"GET /export", at, "GET /account")
	a.config.Limited, a.config.Basics.MaxBody = []string{"read token"}, -1
	_, err := guard.WithRules(&a.mux, a.config)
	want := `guard: the application cannot start, 7 mistakes:
  GET /account: SignedIn also lets the limited role "read token" in; name the roles with Roles
  GET /export: no rule says who may use it
  GET /notes/{id}: Owner also lets the limited role "read token" in; name the roles with WithRole
  GET /notes/{id}: Owns has no function for "nota"
  GET /notse/{id}: the rule has no route
  Owns has a function for "note", and no rule asks for it
  MaxBody is negative`
	if err == nil || err.Error() != want {
		t.Errorf("got %v\nwant %s", err, want)
	}
}

// Whoever adds a field to a rule must teach guard about it. Until then, this is red.
func TestEveryFieldIsKnown(t *testing.T) {
	fields := func(v any) (out []string) {
		typ := reflect.TypeOf(v)
		for i := range typ.NumField() {
			out = append(out, typ.Field(i).Name)
		}
		return out
	}
	for want, v := range map[string]any{
		"Who Roles Object Code WithRoles": access.Grant{}, "Grants Objects Params Reveals": access.Rule{}, "Object Key": access.ParamRef{},
	} {
		if got := strings.Join(fields(v), " "); got != want {
			t.Errorf("%T has the fields %s, and guard knows %s", v, got, want)
		}
	}
	// A field that does not belong to the grant is a mistake and not ignored.
	belongs := map[access.Who]string{
		access.WhoAnyone: "Who", access.WhoSignedIn: "Who", access.WhoNobody: "Who", access.WhoRole: "Who Roles", access.WhoOwner: "Who Object WithRoles", access.WhoLink: "Who Object Code",
	}
	values := map[string]any{"Roles": []string{"user"}, "Object": "note", "Code": "code", "WithRoles": []string{"user"}}
	for who, names := range belongs {
		for _, extra := range append([]string{""}, slices.Sorted(maps.Keys(values))...) {
			g := access.Grant{Who: who}
			v := reflect.ValueOf(&g).Elem()
			for name, value := range values {
				if slices.Contains(strings.Fields(names), name) || name == extra {
					v.FieldByName(name).Set(reflect.ValueOf(value))
				}
			}
			rule := access.Rule{Grants: []access.Grant{g}}
			if who == access.WhoOwner || who == access.WhoLink {
				rule.Objects = []string{"note"}
			}
			a := newApp(access.Rules{"GET /notes/{id}": rule}, "GET /notes/{id}")
			if who != access.WhoOwner {
				clear(a.config.Owns)
			}
			if who == access.WhoLink {
				a.config.Basics.Off = []guard.Off{reason("link", "GET /notes/{id}")}
			}
			_, err := guard.WithRules(&a.mux, a.config)
			if right := extra == "" || slices.Contains(strings.Fields(names), extra); right != (err == nil) {
				t.Errorf("%s with %q: got %v", who, extra, err)
			}
		}
	}
}

// Whoever changes the Config later must not change an application that runs.
func TestRulesAtOnce(t *testing.T) {
	roles := []string{"admin"}
	rules := access.Rules{
		"GET /admin":      {Grants: []access.Grant{{Who: access.WhoRole, Roles: roles}}},
		"GET /notes/{id}": access.Owner("note").WithRole("user"),
		"POST /up":        access.Public,
	}
	var mux route.Mux
	for p := range rules {
		mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, guard.UserOf(r).ID) })
	}
	c := guard.Config{Rules: rules, Roles: []string{"user", "admin"}, User: func(r *http.Request) (guard.User, error) { return userIn(r), nil },
		Owns: guard.Owns{"note": ownsByName}, Basics: guard.Basics{MaxBodyOn: map[string]int64{"POST /up": 3}}}
	h, err := guard.WithRules(&mux, c)
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan bool)
	var changer, senders sync.WaitGroup
	changer.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
				roles[0], c.Roles[0], c.Roles[1] = "user", "x", "y"
				rules["GET /notes/{id}"].Grants[0].WithRoles[0] = "admin"
				rules["GET /admin"] = access.Public
				c.Owns["note"] = func(context.Context, guard.User, map[string]string) (bool, error) { return true, nil }
				c.Basics.MaxBodyOn["POST /up"] = 100
				_ = mux.Routes()
			}
		}
	})
	for i := range 8 {
		name := fmt.Sprintf("u%d", i)
		senders.Go(func() {
			for range 200 {
				for _, c := range []struct {
					method, address, user, body string
					status                      int
				}{
					{"GET", "/admin", name + ",admin", "", 200}, {"GET", "/admin", name + ",user", "", 403}, {"GET", "/admin", "", "", 401},
					{"GET", "/notes/" + name + "-1", name + ",user", "", 200}, {"GET", "/notes/x-1", name + ",user", "", 404},
					{"GET", "/notes/" + name + "-1", name + ",admin", "", 403}, {"POST", "/up", name, "four", 413},
				} {
					rec := send(h, c.method, c.address, c.body, "User", c.user)
					if rec.Code != c.status || rec.Code == 200 && rec.Body.String() != name {
						t.Errorf("%+v: got %d %q", c, rec.Code, rec.Body)
						return
					}
				}
			}
		})
	}
	senders.Wait()
	close(stop)
	changer.Wait()
}

// clearly reads a rule in the strictest way: it is true only if a part that is right in every respect
// lets the request in.
func clearly(rule access.Rule, u guard.User, values map[string]string) bool {
	if len(rule.Grants) == 0 {
		return false
	}
	has := func(list []string) bool {
		return slices.ContainsFunc(list, func(s string) bool { return s != "" && slices.Contains(u.Roles, s) })
	}
	in := false
	for _, g := range rule.Grants {
		switch g.Who {
		case access.WhoAnyone:
			in = true
		case access.WhoSignedIn:
			in = in || u.ID != ""
		case access.WhoRole:
			in = in || u.ID != "" && has(g.Roles)
		case access.WhoOwner:
			mine := u.ID != "" && (g.WithRoles == nil || has(g.WithRoles)) && g.Object != "" && len(values) > 0
			for _, v := range values {
				mine = mine && strings.HasPrefix(v, u.ID+"-")
			}
			in = in || mine
		default:
			return false // Nobody, Link, or a grant that nobody knows
		}
	}
	return in
}

func FuzzRules(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9})
	f.Add([]byte{4, 4, 0, 0, 0, 0, 1, 1})
	f.Add([]byte{1, 3, 2, 1, 1, 1, 0, 2, 0, 0, 1, 9, 9})
	f.Add(bytes.Repeat([]byte{3, 1}, 40))
	f.Fuzz(func(t *testing.T, data []byte) {
		next := func(n int) int {
			if len(data) == 0 {
				return 0
			}
			b := data[0]
			data = data[1:]
			return int(b) % n
		}
		pick := func(list ...string) string { return list[next(len(list))] }
		some := func(list ...string) (out []string) {
			for range next(4) {
				out = append(out, pick(list...))
			}
			if out == nil && next(3) == 0 {
				out = []string{}
			}
			return out
		}
		random := func() access.Rule {
			var r access.Rule
			for range next(4) {
				g := access.Grant{Who: access.Who(pick("anyone", "signed-in", "role", "owner", "owner", "role", "nobody", "link", "", "friend", "Anyone"))}
				if g.Who == access.WhoRole || next(6) == 1 {
					g.Roles = some("user", "admin", "", "other")
				}
				if g.Who == access.WhoOwner || g.Who == access.WhoLink || next(6) == 1 {
					g.Object = pick("note", "note", "note", "folder", "")
				}
				if g.Who == access.WhoLink || next(8) == 1 {
					g.Code = pick("code", "", "id")
				}
				if next(3) == 1 {
					g.WithRoles = some("user", "admin", "", "other")
				}
				r.Grants = append(r.Grants, g)
			}
			r.Objects = some("note", "folder", "")
			if next(2) == 0 {
				r.Objects = []string{"note"}
			}
			if next(3) == 1 {
				r.Params = map[string]access.ParamRef{pick("id", "folder", "x", "path"): {Object: pick("note", "folder", ""), Key: pick("id", "key", "")}}
			}
			r.Reveals = next(4) == 1
			return r
		}
		keys := []string{"GET /notes/{id}", "POST /notes/{id}", "GET /f/{folder}/{id}", "GET /any/{id}", "PUT /any/{id}", "GET /files/{path...}", "GET /mine"}
		rules := access.Rules{}
		for _, k := range keys {
			rules[k] = access.Public
		}
		for range 1 + next(3) {
			rules[keys[next(len(keys))]] = random()
		}
		if next(12) == 11 {
			delete(rules, keys[next(len(keys))])
		}
		needs := map[string]bool{}
		for _, r := range rules {
			for _, g := range r.Grants {
				needs[g.Object] = needs[g.Object] || g.Who == access.WhoOwner
			}
			for _, p := range r.Params {
				needs[p.Object] = true
			}
		}
		// "Owns has a function too many" would hide the other mistakes, so several sets are tried.
		for set := range 4 {
			a := newApp(rules, "GET /notes/{id}", "POST /notes/{id}", "GET /f/{folder}/{id}", "/any/{id}", "GET /files/{path...}", "GET /mine")
			a.config.Roles, a.config.Owns = []string{"user", "admin"}, guard.Owns{}
			if set&1 == 1 {
				a.config.Owns["note"] = ownsByName
			}
			if set&2 == 2 {
				a.config.Owns["folder"] = ownsByName
			}
			h, err := guard.WithRules(&a.mux, a.config)
			if (h == nil) == (err == nil) {
				t.Fatalf("got %v and %v", h, err)
			}
			if err != nil {
				continue
			}
			for _, user := range []string{"", "anna", "anna,user", "anna,admin", "anna,other", ",admin"} {
				for _, c := range []struct {
					key, target string
					values      map[string]string
				}{
					{"GET /notes/{id}", "/notes/anna-1", map[string]string{"id": "anna-1"}}, {"GET /notes/{id}", "/notes/ben-1", map[string]string{"id": "ben-1"}},
					{"POST /notes/{id}", "/notes/anna-1", map[string]string{"id": "anna-1"}}, {"POST /notes/{id}", "/notes/ben-1", map[string]string{"id": "ben-1"}},
					{"GET /f/{folder}/{id}", "/f/anna-1/anna-2", map[string]string{"folder": "anna-1", "id": "anna-2"}},
					{"GET /f/{folder}/{id}", "/f/ben-1/anna-2", map[string]string{"folder": "ben-1", "id": "anna-2"}},
					{"GET /f/{folder}/{id}", "/f/anna-1/ben-2", map[string]string{"folder": "anna-1", "id": "ben-2"}},
					{"GET /any/{id}", "/any/ben-1", map[string]string{"id": "ben-1"}}, {"PUT /any/{id}", "/any/ben-1", map[string]string{"id": "ben-1"}},
					{"GET /files/{path...}", "/files/", map[string]string{"path": ""}}, {"GET /files/{path...}", "/files/anna-1/x", map[string]string{"path": "anna-1/x"}},
					{"GET /mine", "/mine", nil},
				} {
					method, _, _ := strings.Cut(c.key, " ")
					u := userIn(&http.Request{Header: http.Header{"User": {user}}})
					public := slices.ContainsFunc(rules[c.key].Grants, func(g access.Grant) bool { return g.Who == access.WhoAnyone })
					want := clearly(rules[c.key], u, c.values) && (public || user != "anna,other" && user != ",admin")
					if rec, reached := a.ask(h, method, c.target, user); (reached != "") != want {
						t.Fatalf("%s %s as %q with %+v: got %d and reached %q, want %v", method, c.target, user, rules[c.key], rec.Code, reached, want)
					}
				}
			}
		}
	})
}

func FuzzRequests(f *testing.F) {
	for _, target := range []string{"/", "/a/b", "/a%2Fb", "/a/anna-1", "/a/ben-1/c", "//a/b", "/a/../b", "/files/a/%2e%2e/b", "/up/", "/any", "http://api.example.com/a/anna-1", "*", "/a/b?x=y", "/a/%zz", "/a/b#c"} {
		for _, method := range []string{"GET", "HEAD", "POST", "PUT", "CONNECT"} {
			f.Add(method, target, "example.com", "anna,user")
		}
	}
	f.Add("GET", "/a/anna-1", "api.example.com", "root,admin")
	f.Add("DELETE", "/any/1", "x", "")
	routes := valid(f, overlapping)
	kinds := []access.Rule{access.Public, access.SignedIn, access.Roles("admin"), access.Nobody, access.AnyOf(access.Roles("admin"), access.SignedIn)}
	rules := access.Rules{}
	var plain http.ServeMux
	for i, p := range routes {
		plain.HandleFunc(p, func(http.ResponseWriter, *http.Request) {})
		for j, m := range methodsOf {
			rule := kinds[(i+j)%len(kinds)]
			if (strings.Contains(p, "{x}") || strings.Contains(p, "{id}")) && i%2 == 0 {
				rule = access.Owner("note")
			}
			if strings.Contains(p, " ") {
				rules[p] = rule
			} else if !slices.Contains(routes, m+" "+p) {
				rules[m+" "+p] = rule
			}
		}
	}
	a := newApp(rules, routes...)
	h := a.start(f)
	f.Fuzz(func(t *testing.T, method, target, host, user string) {
		read := func() *http.Request {
			r, err := http.ReadRequest(bufio.NewReader(strings.NewReader(method + " " + target + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n")))
			if err != nil {
				return nil
			}
			r.Header.Set("User", user)
			return r
		}
		r, same := read(), read()
		if r == nil {
			return
		}
		a.reached = nil
		h.ServeHTTP(httptest.NewRecorder(), r)
		plain.ServeHTTP(httptest.NewRecorder(), same)
		if len(a.reached) == 0 {
			return
		}
		if len(a.reached) > 1 || a.reached[0] != same.Pattern {
			t.Fatalf("%s %s reached %q, and ServeMux finds %q", method, target, a.reached, same.Pattern)
		}
		key := same.Pattern
		if !strings.Contains(key, " ") {
			key = method + " " + key
			if _, ok := rules[key]; !ok && method == "HEAD" {
				key = "GET " + same.Pattern
			}
		}
		rule, ok := rules[key]
		values := map[string]string{}
		for _, name := range []string{"x", "y", "id"} {
			if strings.Contains(key, "{"+name) {
				values[name] = same.PathValue(name)
			}
		}
		if !ok || !clearly(rule, userIn(same), values) {
			t.Fatalf("%s %s for %s as %q reached %s, and its rule is %+v", method, target, host, user, key, rule)
		}
	})
}

func BenchmarkWithRules(b *testing.B) {
	a := newApp(access.Rules{"GET /a/{id}": access.Owner("note")})
	a.mux.HandleFunc("GET /a/{id}", func(http.ResponseWriter, *http.Request) {})
	h := a.start(b)
	r := httptest.NewRequest("GET", "/a/anna-1", nil)
	r.Header.Set("User", "anna,user")
	b.ReportAllocs()
	for b.Loop() {
		h.ServeHTTP(httptest.NewRecorder(), r)
	}
}
