package start

import (
	"strings"
	"testing"

	"github.com/synt0x-lab/gohardenx/examples/internal/sampletest"
)

// guardedApp is TODO 1.
const guardedApp = `	app := newApp()
	h, err := app.handler()
	if err != nil {
		t.Fatal(err)
	}`

// What a beginner does, from the call of WriteStarter to a green test that read everything.
func TestStarterStepByStep(t *testing.T) {
	f := sampletest.Copy(t)
	const file = "security_test.go"
	// The rules in the new file are written by hand, and not read from the application. So the attacks
	// can notice a wrong rule there.
	if src := f.Start(); src != sampletest.Stored(t, "testdata/security_test.go.txt") {
		t.Errorf("testdata/security_test.go.txt is not this file:\n%s", src)
	}
	src := f.Read(file)
	f.Fails("nothing filled in", "TODO 1: build your application here")
	f.Write(file, sampletest.WithoutFatal(src))
	f.Fails("only the lines with Fatal deleted", "no Target", "no Routes", "no usable LoginCheck", "actor anna has no unique Sees")
	f.Write(file, src)

	f.Replace(file, `	t.Fatal("TODO 1: build your application here, set handler and routes, then delete this line")`, guardedApp,
		"var handler http.Handler ", "var handler http.Handler = h ", "var routes []string ", "var routes = app.mux.Routes() ")
	f.Fails("TODO 1", "TODO 2: create this user in the test database")
	f.Replace(file, `		t.Fatal("TODO 2: create this user in the test database, fill in Sees and Login, then delete this line")`, `		app.addUser(name, role)`,
		`Sees: "",`, `Sees: name + "@example.test",`, `session := ""`, `session := app.startSession(name)`,
		`r.AddCookie(&http.Cookie{Name: "session", Value: session})`, `r.AddCookie(session)`)
	f.Fails("TODO 2", "no usable LoginCheck")
	f.Replace(file, `LoginCheck: "",`, `LoginCheck: "GET /account",`) // the roles of TODO 4 fit
	f.Fails("TODO 3 and 4", "GHX-RULE-01  4 routes have no rule")
	f.Replace(file, `"GET /account":     access.Rule{}`, `"GET /account":     access.SignedIn`,
		`"GET /admin/users": access.Rule{}`, `"GET /admin/users": access.Roles("admin")`,
		`"GET /notes/{id}":  access.Rule{}`, `"GET /notes/{id}":  access.Owner("note")`)
	f.Fails("one rule is missing", "GHX-RULE-01  1 route has no rule", `"POST /notes/{id}": access.Rule{}`)
	f.Replace(file, `"POST /notes/{id}": access.Rule{}`, `"POST /notes/{id}": access.Owner("note")`)
	f.Fails("TODO 5", "Objects has no entry for note")
	f.Uncomment(file, `// "note": {`, "\t\t\t// },\n")
	f.Replace(file, `id := ""`, `id := strconv.Itoa(app.addNote(owner, marker))`, `	"testing"`, `	"strconv"`+"\n"+`	"testing"`)
	const byStatus = "Held by a 4xx alone, no proof text to look for (see Request.Shows):\n          GET /account\n          GET /admin/users\n"
	addSnapshot(f)
	if out := f.Passes("TODO 6"); !strings.Contains(out, byStatus) {
		t.Errorf("the report does not say what TODO 7 is for:\n%s", out)
	}
	// Without Shows, the test cannot tell that the page for administrators opened. It fails all the same.
	mustNotice(f, "TODO 6", "INCONCLUSIVE  GET /admin/users: cannot tell success from refusal")
	f.Uncomment(file, `// "GET /admin/users": {Shows`, "attack.Marker})},")
	f.Replace(file, `attack.JSON(map[string]string{"text": attack.Marker})}, // or attack.Form`, `attack.Form(url.Values{"text": {attack.Marker}})},`,
		`	"net/http"`, `	"net/http"`+"\n"+`	"net/url"`)
	if out := f.Passes("TODO 7"); strings.Contains(out, byStatus) {
		t.Errorf("Shows has no effect:\n%s", out)
	}
	mustNotice(f, "TODO 7", "BROKEN  GHX-ACCESS-02  GET /admin/users")
}

// addSnapshot does what the report asks for, because the application uses guard.WithRules.
func addSnapshot(f *sampletest.Folder) {
	f.Fails("no snapshot is set", "INCONCLUSIVE  the spec is incomplete: no Snapshot")
	f.Replace("security_test.go", `LoginCheck: "GET /account",`, `LoginCheck: "GET /account", Snapshot: "testdata/permissions.json",`)
	const line = `GOHARDENX_UPDATE=snapshot go test -run '^TestSecurity$' .`
	f.Fails("the snapshot is new", "the snapshot does not exist", line)
	f.Shell(line) // it always fails, and the next run shows whether it wrote the file
}

// mustNotice checks that the filled-in file notices a wrong rule in the application.
func mustNotice(f *sampletest.Folder, step, admin string) {
	for name, c := range map[string]struct{ right, wrong, want string }{
		"everybody sees the users":     {`"GET /admin/users": access.Roles("admin")`, `"GET /admin/users": access.SignedIn`, admin},
		"everybody reads every note":   {`"GET /notes/{id}":  access.Owner("note")`, `"GET /notes/{id}":  access.SignedIn`, "BROKEN  GHX-ACCESS-04  GET /notes/{id}"},
		"everybody changes every note": {`"POST /notes/{id}": access.Owner("note")`, `"POST /notes/{id}": access.SignedIn`, "BROKEN  GHX-ACCESS-04  POST /notes/{id}"},
	} {
		app := f.Read("app.go")
		f.Replace("app.go", c.right, c.wrong)
		f.Fails(step+", "+name, c.want)
		f.Write("app.go", app)
	}
}

// A route for every method, and the handler of "no such page", are only a comment in the new
// file. With the lines that it asks for, the test is green.
func TestStarterWithComments(t *testing.T) {
	f := sampletest.Copy(t)
	const file = "security_test.go"
	f.Replace("app.go", `	a.mux.HandleFunc("GET /admin/users", a.listUsers)
`, `	a.mux.HandleFunc("/export", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "only GET", http.StatusMethodNotAllowed)
			return
		}
		a.account(w, r)
	})
`, `"GET /admin/users": access.Roles("admin")`, `"GET /export":      access.SignedIn`,
		"	return guard.WithRules(&a.mux, a.config())", `	h, err := guard.WithRules(&a.mux, a.config())
	if err != nil {
		return nil, err
	}
	return a.withFrontPage(h)`, "type user struct", `func (a *app) routes() []string { return append(a.mux.Routes(), route.Fallback) }

func (a *app) withFrontPage(guarded http.Handler) (http.Handler, error) {
	m := http.NewServeMux()
	for _, r := range a.mux.Routes() {
		m.Handle(r, guarded)
	}
	front, err := guard.WithoutRules(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		page(w, "front page")
	}), guard.Basics{})
	m.Handle("/", front)
	return m, err
}

type user struct`)
	f.Replace("once_test.go", "newApp().mux.Routes()", "newApp().routes()")
	f.Start()
	export := `// "/export" serves every method: write one entry for each, such as "GET /export"`
	fallback := `// "/ (fallback)" serves every method: write one entry for each, such as "GET / (fallback)"`
	f.Replace(file, `	t.Fatal("TODO 1: build your application here, set handler and routes, then delete this line")`, guardedApp,
		"var handler http.Handler ", "var handler http.Handler = h ", "var routes []string ", "var routes = app.routes() ",
		`		t.Fatal("TODO 2: create this user in the test database, fill in Sees and Login, then delete this line")`, `		app.addUser(name, role)`,
		`Sees: "",`, `Sees: name + "@example.test",`, `session := ""`, `session := app.startSession(name)`,
		`r.AddCookie(&http.Cookie{Name: "session", Value: session})`, `r.AddCookie(session)`,
		`LoginCheck: "",`, `LoginCheck: "GET /account",`,
		`"GET /account": access.Rule{}`, `"GET /account": access.SignedIn`,
		`"GET /notes/{id}":  access.Rule{}`, `"GET /notes/{id}":  access.Owner("note")`,
		`			"POST /notes/{id}": access.Rule{},`+"\n", "", // it is left out instead, as the comment says
		`		// LeftOut: []attack.LeftOut{{Routes: []string{"GET /healthz"}, Reason: "TestHealth covers it"}},`,
		`		LeftOut: []attack.LeftOut{{Routes: []string{"POST /notes/{id}"}, Reason: "TestEdit covers it"}},`,
		`id := ""`, `id := strconv.Itoa(app.addNote(owner, marker))`, `	"testing"`, `	"strconv"`+"\n"+`	"testing"`)
	f.Uncomment(file, `// "note": {`, "\t\t\t// },\n")
	f.Fails("the comments are left", "GHX-RULE-01  2 routes have no rule", export, fallback)
	f.Replace(file, export, `"GET /export": access.SignedIn,`)
	f.Fails("one comment is left", "GHX-RULE-01  1 route has no rule", fallback)
	f.Replace(file, fallback, `"GET / (fallback)": access.Public,`)
	addSnapshot(f)
	if out := f.Passes("filled in"); !strings.Contains(out, "1 of 5 routes left out") {
		t.Errorf("the route is not left out:\n%s", out)
	}
}
