package attack

import (
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/build"
	"go/format"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// WriteStarter writes a first security test for an application into a new file. Call it once,
// from a test in the package that the new test shall belong to:
//
//	func TestStarter(t *testing.T) { attack.WriteStarter(t, "security_test.go", newApp().mux.Routes()) }
//
// The file has a line for each route and says what to fill in. It compiles as it is, and its
// test fails at least until every route has a rule. WriteStarter does not suggest who may use
// a route: a guess that nobody checks would make the test green for the wrong reason.
//
// The test that calls WriteStarter always fails, also when the file was written, so that the
// call is not left behind. Remove it afterwards. WriteStarter never changes a file that
// exists. The name must end in _test.go and have no folder.
func WriteStarter(t *testing.T, file string, routes []string) {
	t.Helper()
	onlyInTests()
	if err := writeStarter(file, routes, callers(), (*os.File).Write); err != nil {
		t.Fatalf("gohardenx: %v; nothing was written", err)
	}
	t.Errorf("gohardenx: wrote %s. Remove this call of WriteStarter, and follow the TODOs in the file", file)
}

// callers returns the names of the test files that led to the call, the nearest first.
func callers() []string {
	pc := make([]uintptr, 32)
	frames := runtime.CallersFrames(pc[:runtime.Callers(3, pc)])
	var out []string
	for {
		f, more := frames.Next()
		if strings.HasSuffix(f.File, "_test.go") {
			out = append(out, filepath.Base(f.File))
		}
		if !more {
			return out
		}
	}
}

// writeStarter creates the file, or leaves nothing behind.
func writeStarter(file string, routes, callers []string, write func(*os.File, []byte) (int, error)) error {
	if !plainName.MatchString(file) || !everywhere(file) {
		return fmt.Errorf("%q must be the name of a file in the folder of this test, end in _test.go, and not be for one system only", file)
	}
	if err := mustBeNew(file); err != nil {
		return err
	}
	pkg, err := packageOf(callers)
	if err != nil {
		return err
	}
	src, err := starter(pkg, routes)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644) // #nosec G302 G304 -- source code, and a plain name
	if err != nil {
		return err
	}
	_, err = write(f, src)
	if err = errors.Join(err, f.Close()); err != nil {
		return errors.Join(err, os.Remove(file))
	}
	return nil
}

// mustBeNew returns an error if the file exists. One without the test may be what is left of
// a run that was interrupted, and it can be a valid file that tests nothing.
func mustBeNew(file string) error {
	if _, err := os.Lstat(file); err != nil {
		return nil // whatever else is wrong, creating the file says so
	}
	f, _ := parser.ParseFile(token.NewFileSet(), file, nil, parser.SkipObjectResolution) // nil, or what can be read of it
	if f == nil || !slices.Contains(declared(f), "TestSecurity") {
		return fmt.Errorf("%s exists already, but has no TestSecurity; if an earlier run was interrupted, delete it", file)
	}
	return fmt.Errorf("%s exists already; if it is your security test, remove the call of WriteStarter", file)
}

var plainName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*_test\.go$`)

// everywhere reports whether go test uses a file with this name on every system.
func everywhere(file string) bool {
	ctx := build.Default
	ctx.GOOS, ctx.GOARCH = "none", "none" // a name such as x_linux_test.go is for one system only
	ctx.OpenFile = func(string) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader("package p\n")), nil }
	ok, err := ctx.MatchFile(".", file)
	return ok && err == nil
}

// starter returns the new file. Text of a route is in it only as a quoted string.
func starter(pkg string, routes []string) ([]byte, error) {
	if len(routes) == 0 {
		return nil, errors.New("the list of routes is empty; build the application first, and pass the routes that it has then")
	}
	var lines []string
	objects := false
	for _, s := range routes {
		p, err := parsePattern(s)
		if err != nil {
			return nil, err
		}
		objects = objects || slices.ContainsFunc(p.placeholders(), func(n string) bool { return n != Tail })
		note(&lines, p.String())
	}
	slices.SortStableFunc(lines, func(a, b string) int {
		p, _ := parsePattern(a)
		q, _ := parsePattern(b)
		return strings.Compare(p.withMethod("").String(), q.withMethod("").String())
	})
	var b bytes.Buffer
	fmt.Fprintf(&b, starterHead, pkg)
	for _, s := range lines {
		p, _ := parsePattern(s)
		if p.method == "" {
			fmt.Fprintf(&b, "// %q serves every method: write one entry for each, such as %q\n", p, p.withMethod(http.MethodGet))
			continue
		}
		fmt.Fprintf(&b, "%q: access.Rule{},\n", p)
	}
	b.WriteString("},\n")
	last := 6
	if objects {
		b.WriteString(starterObjects)
		last++
	}
	fmt.Fprintf(&b, starterRequests, last)
	b.WriteString(starterMore + "}\n}\n" + starterProof)
	return format.Source(b.Bytes())
}

// packageOf returns the package of the test that calls, if the names of the file are free in it.
func packageOf(callers []string) (string, error) {
	pkg := ""
	fset := token.NewFileSet()
	for _, c := range callers {
		if f, err := parser.ParseFile(fset, c, nil, parser.PackageClauseOnly); err == nil {
			pkg = f.Name.Name
			break
		}
	}
	if pkg == "" {
		return "", errors.New("the source of this test is not in the working directory; run it with go test in its own folder")
	}
	files, _ := filepath.Glob("*.go") // the pattern is valid
	for _, name := range files {
		f, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil || f.Name.Name != pkg {
			continue // it does not compile, and go test says so
		}
		for _, taken := range declared(f) {
			if slices.Contains(starterNames, taken) {
				return "", fmt.Errorf("%s already declares %s, which the new file needs", name, taken)
			}
		}
	}
	return pkg, nil
}

func declared(f *ast.File) []string {
	var out []string
	for _, d := range f.Decls {
		switch d := d.(type) {
		case *ast.FuncDecl:
			if d.Recv == nil {
				out = append(out, d.Name.Name)
			}
		case *ast.GenDecl:
			for _, s := range d.Specs {
				switch s := s.(type) {
				case *ast.TypeSpec:
					out = append(out, s.Name.Name)
				case *ast.ValueSpec:
					for _, n := range s.Names {
						out = append(out, n.Name)
					}
				}
			}
		}
	}
	return out
}

// starterNames are the names that the new file declares or imports.
var starterNames = []string{"TestSecurity", "securitySpec", "access", "attack", "http", "testing"}

const starterHead = `package %s

import (
	"net/http"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/attack"
)

// TestSecurity attacks the application. Do the TODOs from top to bottom, and run the test
// after each one: go test -run TestSecurity -v .
// It fails at least until every route has a rule. After that it can be green although
// something is missing, so do the last TODO too.
func TestSecurity(t *testing.T) { attack.Run(t, securitySpec(t)) }

func securitySpec(t *testing.T) attack.Spec {
	t.Helper()

	t.Fatal("TODO 1: build your application here, set handler and routes, then delete this line")
	var handler http.Handler // your application, with a test database and never the real one
	var routes []string      // what you gave to WriteStarter: the call, not a copy of the list

	actor := func(name, role string) attack.Actor {
		t.Fatal("TODO 2: create this user in the test database, fill in Sees and Login, then delete this line")
		return attack.Actor{
			Name: name,
			Role: role,
			Sees: "", // a text that only this user gets on LoginCheck, such as the e-mail address
			Login: func() (attack.Auth, error) {
				session := "" // start a new session for this user, without the password
				return func(r *http.Request) error {
					// The name of your cookie. For a token: r.Header.Set("Authorization", "Bearer "+session)
					r.AddCookie(&http.Cookie{Name: "session", Value: session})
					return nil
				}, nil
			},
		}
	}

	return attack.Spec{
		Target:     attack.Handler(handler),
		Routes:     routes,
		LoginCheck: "", // TODO 3: a page that shows who is signed in, such as "GET /account"
		Actors: []attack.Actor{ // TODO 4: your own roles; two users have the same one
			actor("anna", "user"), actor("ben", "user"), actor("root", "admin"),
		},
		// TODO 5: who may use each route? Replace access.Rule{} by access.Public,
		// access.SignedIn, access.Roles("admin"), access.Owner("note") or access.Nobody.
		// Begin with the page of TODO 3: the first run with a rule also tries the logins.
		// If another test covers a route, delete its line here and name it in LeftOut:
		// LeftOut: []attack.LeftOut{{Routes: []string{"GET /healthz"}, Reason: "TestHealth covers it"}},
		Rules: access.Rules{
`

const starterObjects = `// TODO 6: one entry for each name in access.Owner, such as "note". A route with an ID can also
// be for a role: access.Roles("admin").On("account") needs the entry "account".
Objects: map[string]attack.Object{
	// "note": {
	// 	New: func(owner, marker string) (attack.Params, error) {
	// 		id := "" // store a new note of the user owner, with marker as its text
	// 		return attack.Params{"id": id}, nil // the name in braces in the route
	// 	},
	// 	Missing: attack.Params{"id": "999999"}, // an ID that no note has
	// 	Read:    "GET /notes/{id}",             // the page that shows the text
	// },
},
`

const starterRequests = `// TODO %d: what the attacks cannot know. Do it also if the test is green by now. Read the
// report (-v shows it) to its end, because its lists say what was not checked. A route under
// "Held by a 4xx alone" needs Shows: a text that only a successful answer has. A route that
// writes needs a Body. If users must not set some of its fields, name one in Extra: the
// attacks do not guess it. If it can be set, the user keeps it until the test ends.
Requests: map[string]attack.Request{
	// "GET /admin/users": {Shows: "ben@example.test"},
	// "POST /notes/{id}": {Body: attack.JSON(map[string]string{"text": attack.Marker})}, // or attack.Form
	// "POST /account": {Body: attack.JSON(map[string]string{"name": attack.Marker}), Extra: []attack.Extra{
	// 	{Field: "admin", Value: true, Read: "GET /account", Shows: ` + "`" + `"admin":true` + "`" + `},
	// }},
},
// The test can also try what follows. Each part is off until you fill it in and remove its slashes.

// A file with what each user can do. The run then shows the line that writes it. An application with
// guard.WithRules needs it.
`

// starterMore has samples that somebody can take as they are. Each one begins with a field of Spec.
const starterMore = `// Snapshot: "testdata/permissions.json",

// Does a login still work after the logout, or after its time is over?
// Sessions: []attack.Session{{
// 	Actor:  "anna",
// 	Logout: "POST /logout",
// 	Expire: func(user string) error {
// 		return nil // let all logins of this user run out in the test database
// 	},
// }},

// Does a limit hold if many requests come at the same moment?
// Races: []attack.Race{{
// 	Route:  "POST /events/{id}/tickets",
// 	Actors: []string{"anna", "ben"},
// 	Most:   1,
// 	New: func() (attack.Params, attack.Body, error) {
// 		event := "" // store a new event with one ticket left
// 		return attack.Params{"id": event}, attack.Body{}, nil
// 	},
// 	Count: func(p attack.Params) (int, error) {
// 		return 0, nil // how many tickets of the event p["id"] are sold, from the database
// 	},
// }},

// Is a login or a password in the log? Let the application write its log into a file or a buffer.
// Log: func() ([]byte, error) {
// 	return nil, nil // all that it wrote since the test began
// },

// The names under which browsers open the application. If it checks them, it must refuse others.
// Hosts: []string{"notes.example.com"},
`

// starterProof is a second test. It is in comments, because it needs code that only the user can write.
const starterProof = `
// Would the attacks notice a missing defence? Write this when TestSecurity is green. Let securitySpec
// take off, and build the application without the defence of that name. Code that removes a defence
// belongs in a _test.go file.
//
// func TestDefences(t *testing.T) {
// 	build := func(t *testing.T, off string) attack.Spec {
// 		if off != "" {
// 			t.Fatalf("build the application without %q here", off)
// 		}
// 		return securitySpec(t)
// 	}
// 	attack.ProveRoutes(t, build,
// 		attack.Proof{Defence: "owner", Routes: []string{"GET /notes/{id}", "POST /notes/{id}"}},
// 		attack.Proof{Unproven: "public page, no defence to take out", Routes: []string{"GET /{$}"}},
// 	)
// }
`
