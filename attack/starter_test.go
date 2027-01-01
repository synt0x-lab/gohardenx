package attack

import (
	"errors"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/synt0x-lab/gohardenx/route"
)

// Each case is a package of its own in one module, so that go runs once for all of them.
type starterCase struct {
	routes  []string
	file    string            // security_test.go if empty
	pkg     string            // of the test that calls; the folder if empty
	call    string            // what TestOnce does; calls WriteStarter if empty
	others  map[string]string // files that are there before
	wrong   string            // the error, or "" if the file is written
	rules   []string          // the keys in the file; the routes if nil
	inFile  []string
	outFile []string // must not be there
}

func starterCases() map[string]starterCase {
	a := []string{"GET /a"}
	many := make([]string, 236)
	for i := range many {
		many[i] = fmt.Sprintf("GET /part%03d/{id}/x", i)
	}
	const comment = "// %q serves every method: write one entry for each, such as %q\n"
	cases := map[string]starterCase{
		"plain":    {routes: []string{"POST /b", "GET /b", "GET /a"}, rules: []string{"GET /a", "GET /b", "POST /b"}, inFile: []string{"TODO 6: what"}, outFile: []string{"Objects:", "TODO 7"}},
		"object":   {routes: []string{"GET /a/{id}"}, inFile: []string{"TODO 6: one entry", "Objects:", "TODO 7: what"}},
		"norest":   {routes: []string{"GET /files/"}, outFile: []string{"Objects:"}},
		"many":     {routes: many},
		"twice":    {routes: []string{"GET /a", "GET  /a", "GET /a"}, rules: a},
		"nomethod": {routes: []string{"/export", "GET /export"}, rules: []string{"GET /export"}, inFile: []string{fmt.Sprintf(comment, "/export", "GET /export")}},
		"fallback": {routes: []string{"GET /", route.Fallback}, rules: []string{"GET /"}, inFile: []string{fmt.Sprintf(comment, "/ (fallback)", "GET / (fallback)")}},
		"external": {routes: a, pkg: "external_test"},
		// A test outside of the package uses a helper of the tests inside. That one calls.
		"nearest": {routes: a, call: "nearest.Once(t)", others: map[string]string{"helper_test.go": "package nearest\n\nimport (\n\tgx \"github.com/synt0x-lab/gohardenx/attack\"\n\ttt \"testing\"\n)\n\n" +
			"func Once(t *tt.T) { gx.WriteStarter(t, \"security_test.go\", []string{\"GET /a\"}) }\n"}},
		"leftout":   {routes: a, inFile: []string{"name it in LeftOut:", "// LeftOut: []attack.LeftOut{{"}},
		"empty":     {wrong: "the list of routes is empty; build the application first, and pass the routes that it has then"},
		"badroute":  {routes: []string{"GET /a", "GET nothing"}, wrong: `"GET nothing" is not a route pattern`},
		"badinline": {routes: []string{"/z\nfunc init() { panic(1) }"}, wrong: `"/z\nfunc init() { panic(1) }" is not a route pattern`},
		"othername": {routes: a, file: "my-first2_test.go"},

		// What is there already.
		"exists":      {routes: a, others: map[string]string{"security_test.go": "package exists\n\nimport \"testing\"\n\nfunc TestSecurity(*testing.T) {}\n"}, wrong: "security_test.go exists already; if it is your security test, remove the call of WriteStarter"},
		"interrupted": {routes: a, others: map[string]string{"security_test.go": "package interrupted\n"}, wrong: "security_test.go exists already, but has no TestSecurity; if an earlier run was interrupted, delete it"},
		"method":      {routes: a, others: map[string]string{"app.go": "package method\n\ntype T struct{}\n\nfunc (T) TestSecurity() {}\n"}},
		"otherpkg":    {routes: a, pkg: "otherpkg_test", others: map[string]string{"app.go": "package otherpkg\n\nfunc securitySpec() {}\n\nvar _ = securitySpec\n"}},
	}
	for _, name := range starterNames {
		for kind, decl := range map[string]string{"func": "func %s() {}", "type": "type %s int", "var": "var x, %s int", "const": "const (\n\ty = 1\n\t%s = 2\n)"} {
			dir := "taken" + strings.ToLower(name) + kind
			cases[dir] = starterCase{routes: a, wrong: "app.go already declares " + name + ", which the new file needs",
				others: map[string]string{"app.go": "package " + dir + "\n\n" + fmt.Sprintf(decl, name) + "\n"}}
		}
	}
	for i, file := range []string{"sub/x_test.go", "nosuch/x_test.go", "../x_test.go", "/tmp/x_test.go", `sub\x_test.go`, "x.go", "x_test.txt", "_test.go", "_x_test.go",
		".x_test.go", "x_linux_test.go", "x_windows_test.go", "x_arm64_test.go", "x y_test.go", "x\n_test.go", "", "."} {
		c := starterCase{routes: a, file: file, wrong: "must be the name of a file in the folder of this test, end in _test.go, and not be for one system only"}
		if file == "" {
			c.file = "nothing"
		}
		cases["badname"+strconv.Itoa(i)] = c
	}
	for i, s := range hostileRoutes {
		cases["hostile"+strconv.Itoa(i)] = starterCase{routes: []string{s}}
	}
	return cases
}

var hostileRoutes = []string{"GET /a\": access.Public, \"GET /b", "GET /`+x+`", "GET /x\n\"GET /y\": access.Public,", "GET /*/x", "GET /*/ }",
	"GET /\u202eabc", "GET /\xff\x00", "GET /{id}\r\n//", "GET /\u2028x", `GET /\`, "GET /%d%s", "GET /};func init(){panic(1)}"}

func TestStarter(t *testing.T) {
	cases := starterCases()
	dir := t.TempDir()
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	put := func(name, text string) {
		name = filepath.Join(dir, name)
		if err := errors.Join(os.MkdirAll(filepath.Dir(name), 0o750), os.WriteFile(name, []byte(text), 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	run := func(args ...string) string {
		cmd := exec.Command("go", args...) // #nosec G204
		cmd.Dir, cmd.Env = dir, append(os.Environ(), "GOWORK=off", "GOFLAGS=-mod=mod", "GOPROXY=off")
		out, _ := cmd.CombinedOutput()
		return string(out)
	}
	put("go.mod", "module example.test/starter\n\ngo 1.26\n\nrequire github.com/synt0x-lab/gohardenx v0.0.0\n\nreplace github.com/synt0x-lab/gohardenx => "+root+"\n")
	before := map[string]map[string]string{}
	for name, c := range cases {
		put(name+"/app.go", "package "+name+"\n")
		for file, text := range c.others {
			put(name+"/"+file, text)
		}
		pkg, file := c.pkg, c.file
		if pkg == "" {
			pkg = name
		}
		if file == "" {
			file = "security_test.go"
		}
		if c.call != "" {
			put(name+"/once_test.go", fmt.Sprintf("package %s_test\n\nimport (\n\t\"testing\"\n\n\t\"example.test/starter/%s\"\n)\n\nfunc TestOnce(t *testing.T) { %s }\n", name, name, c.call))
			before[name] = filesIn(t, filepath.Join(dir, name))
			continue
		}
		// The imports have other names, because the package may declare the usual ones.
		put(name+"/once_test.go", fmt.Sprintf("package %s\n\nimport (\n\tgx \"github.com/synt0x-lab/gohardenx/attack\"\n\ttt \"testing\"\n)\n\n"+
			"func TestOnce(t *tt.T) { gx.WriteStarter(t, %q, %#v) }\n", pkg, file, c.routes))
		before[name] = filesIn(t, filepath.Join(dir, name))
	}

	outs := map[string]string{} // by case
	for _, part := range strings.Split(run("test", "-run=^TestOnce$", "./..."), "--- FAIL: TestOnce")[1:] {
		name := regexp.MustCompile(`FAIL\texample\.test/starter/(\S+)`).FindStringSubmatch(part)
		if name == nil {
			t.Fatalf("no package in %q", part)
		}
		outs[name[1]] = part
	}
	written := map[string]string{} // case to file
	for name, c := range cases {
		out, after := outs[name], filesIn(t, filepath.Join(dir, name))
		if out == "" {
			t.Errorf("%s: the call did not fail", name)
			continue
		}
		if c.wrong != "" {
			if !strings.Contains(out, c.wrong) || !strings.Contains(out, "; nothing was written") {
				t.Errorf("%s: missing %q in %s", name, c.wrong, out)
			}
			if fmt.Sprint(after) != fmt.Sprint(before[name]) {
				t.Errorf("%s: the folder changed: %v", name, after)
			}
			continue
		}
		file := c.file
		if file == "" {
			file = "security_test.go"
		}
		src := after[file]
		if !strings.Contains(out, "gohardenx: wrote "+file+". Remove this call of WriteStarter") || len(after) != len(before[name])+1 || src == "" {
			t.Errorf("%s: not written: %s\n%v", name, out, after)
			continue
		}
		written[name] = filepath.Join(name, file)
		pkg, rules := c.pkg, c.rules
		if pkg == "" {
			pkg = name
		}
		if rules == nil {
			rules = c.routes
		}
		if !strings.HasPrefix(src, "package "+pkg+"\n") {
			t.Errorf("%s: wrong package in %.40q", name, src)
		}
		mustHaveOnly(t, src, rules)
		for _, s := range c.inFile {
			if !strings.Contains(src, s) {
				t.Errorf("%s: missing %q in\n%s", name, s, src)
			}
		}
		for _, s := range c.outFile {
			if strings.Contains(src, s) {
				t.Errorf("%s: unexpected %q in\n%s", name, s, src)
			}
		}
	}

	// The same call again, as if it was left behind.
	again := run("test", "-run=^TestOnce$", "./plain", "./many", "./external")
	if n := strings.Count(again, "security_test.go exists already; if it is your security test, remove the call of WriteStarter"); n != 3 {
		t.Errorf("a call that is left behind: %s", again)
	}
	var packages []string
	for name := range written {
		packages = append(packages, "./"+name)
	}
	slices.Sort(packages)
	if out := run(append([]string{"vet"}, packages...)...); out != "" {
		t.Errorf("go vet: %s", out)
	}
	mustFail := func(when string) {
		out := run(append([]string{"test", "-v", "-run=^TestSecurity$"}, packages...)...)
		if n := strings.Count(out, "--- FAIL: TestSecurity"); n != len(packages) || strings.Contains(out, "SKIP") || strings.Contains(out, "PASS") {
			t.Errorf("%s: %d of %d failed as a test\n%s", when, n, len(packages), out)
		}
	}
	mustFail("not filled in")
	for name, file := range written {
		src := filesIn(t, filepath.Join(dir, name))[filepath.Base(file)]
		put(file, regexp.MustCompile(`(?m)^\s*t\.Fatal\(.*\n`).ReplaceAllString(src, ""))
	}
	mustFail("without the lines that stop the test")
}

// Flags that change what the test knows about its own source.
func TestStarterFlags(t *testing.T) {
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	put := func(name, text string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put("go.mod", "module example.test/flags\n\ngo 1.26\n\nrequire github.com/synt0x-lab/gohardenx v0.0.0\n\nreplace github.com/synt0x-lab/gohardenx => "+root+"\n")
	put("once_test.go", `package flags

import (
	"testing"

	"github.com/synt0x-lab/gohardenx/attack"
)

func TestOnce(t *testing.T) { attack.WriteStarter(t, "security_test.go", []string{"GET /a"}) }

func TestManyAtOnce(t *testing.T) {
	for range 8 {
		t.Run("", func(t *testing.T) {
			t.Parallel()
			attack.WriteStarter(t, "security_test.go", []string{"GET /a"})
		})
	}
}
`)
	command := func(name string, args ...string) *exec.Cmd {
		cmd := exec.Command(name, args...) // #nosec G204
		cmd.Dir, cmd.Env = dir, append(os.Environ(), "GOWORK=off", "GOFLAGS=-mod=mod", "GOPROXY=off")
		return cmd
	}
	file := filepath.Join(dir, "security_test.go")
	for name, args := range map[string][]string{"trimpath": {"-trimpath", "-run=TestOnce"}, "cover": {"-cover", "-run=TestOnce"}, "at once": {"-run=TestManyAtOnce"}} {
		out, err := command("go", append([]string{"test"}, args...)...).CombinedOutput()
		src := filesIn(t, dir)["security_test.go"]
		if err == nil || strings.Count(string(out), "gohardenx: wrote security_test.go") != 1 {
			t.Errorf("%s: %v\n%s", name, err, out)
		}
		mustHaveOnly(t, src, []string{"GET /a"})
		if err := os.Remove(file); err != nil {
			t.Error(err)
		}
	}
	if out, err := command("go", "test", "-c", "-o", "once.exe").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	elsewhere := command(filepath.Join(dir, "once.exe"), "-test.run=TestOnce")
	elsewhere.Dir = t.TempDir()
	out, err := elsewhere.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "the source of this test is not in the working directory") || len(filesIn(t, elsewhere.Dir)) != 0 {
		t.Errorf("elsewhere: %v\n%s", err, out)
	}
}

// The samples in the comments must compile when somebody removes the slashes, each alone and all together.
func TestStarterSamples(t *testing.T) {
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	src, err := starter("app", []string{"GET /notes/{id}", "POST /notes/{id}"})
	if err != nil {
		t.Fatal(err)
	}
	slashes := regexp.MustCompile(`(?m)^(\s*)// ?`)
	// A sample begins with the name of a field or of a function, and ends before an empty line or a line without slashes.
	begin := regexp.MustCompile(`(?m)^\s*// ("[^"\n]+": \{|[A-Z]\w+: |func )`)
	end := regexp.MustCompile(`(?m)^\s*($|[^/\s])`)
	type sample struct {
		name     string
		from, to int
	}
	var samples []sample
	for at := 0; ; {
		m := begin.FindStringSubmatchIndex(string(src[at:]))
		if m == nil {
			break
		}
		from, to := at+m[0], len(src)
		if e := end.FindIndex(src[from:]); e != nil {
			to = from + e[0]
		}
		samples = append(samples, sample{strings.Trim(string(src[at+m[2]:at+m[3]]), `":{ `), from, to})
		at = to
	}
	var names []string
	for _, s := range samples {
		names = append(names, s.name)
	}
	if want := []string{"LeftOut", "note", "GET /admin/users", "Snapshot", "Sessions", "Races", "Log", "Hosts", "func"}; !slices.Equal(names, want) {
		t.Fatalf("samples %q, want %q in\n%s", names, want, src)
	}
	dir := t.TempDir()
	writeText(t, filepath.Join(dir, "go.mod"), "module example.test/samples\n\ngo 1.26\n\nrequire github.com/synt0x-lab/gohardenx v0.0.0\n\nreplace github.com/synt0x-lab/gohardenx => "+root+"\n")
	for i := range len(samples) + 1 {
		var b strings.Builder
		last := 0
		for j, s := range samples {
			if i == j || i == len(samples) {
				b.Write(src[last:s.from])
				b.WriteString(slashes.ReplaceAllString(string(src[s.from:s.to]), "$1"))
				last = s.to
			}
		}
		b.Write(src[last:])
		folder := filepath.Join(dir, "s"+strconv.Itoa(i))
		writeText(t, filepath.Join(folder, "security_test.go"), b.String())
		writeText(t, filepath.Join(folder, "app.go"), "package app\n")
	}
	run := func(args ...string) (string, error) {
		cmd := exec.Command("go", args...) // #nosec G204
		cmd.Dir, cmd.Env = dir, append(os.Environ(), "GOWORK=off", "GOFLAGS=-mod=mod", "GOPROXY=off")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := run("vet", "./..."); err != nil {
		t.Errorf("a sample does not compile: %v\n%s", err, out)
	}
	if out, err := run("test", "./..."); err == nil || strings.Count(out, "--- FAIL: TestSecurity") != len(samples)+1 || strings.Contains(out, "--- PASS") {
		t.Errorf("not every one fails until it is filled in: %v\n%s", err, out)
	}
}

func TestStarterWriteFails(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.WriteFile("once_test.go", []byte("package x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	full := errors.New("the disk is full")
	write := func(f *os.File, b []byte) (int, error) {
		n, _ := f.Write(b[:len("package x\n")])
		return n, full
	}
	if err := writeStarter("security_test.go", []string{"GET /a"}, []string{"once_test.go"}, write); !errors.Is(err, full) {
		t.Errorf("got %v", err)
	}
	if got := filesIn(t, "."); len(got) != 1 {
		t.Errorf("something is left: %v", got)
	}
	closed := func(f *os.File, b []byte) (int, error) {
		n, _ := f.Write(b)
		return n, f.Close() // so that closing it again fails
	}
	if err := writeStarter("security_test.go", []string{"GET /a"}, []string{"once_test.go"}, closed); !errors.Is(err, os.ErrClosed) || len(filesIn(t, ".")) != 1 {
		t.Errorf("an error of Close: %v", err)
	}
	// A link that leads nowhere is not followed.
	if err := os.Symlink("nowhere_test.go", "security_test.go"); err != nil {
		t.Skipf("the rest needs a symbolic link, which Windows only allows to some users: %v", err)
	}
	err := writeStarter("security_test.go", []string{"GET /a"}, []string{"once_test.go"}, (*os.File).Write)
	if _, gone := os.Lstat("nowhere_test.go"); err == nil || !strings.Contains(err.Error(), "exists already") || gone == nil {
		t.Errorf("link: %v", err)
	}
	if err := os.Remove("security_test.go"); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		t.Skip("the rest needs a folder without the right to write, and Chmod cannot take it away on Windows")
	}
	// Whatever the check before says, the file is only created if it is new.
	if err := os.Chmod(".", 0o500); err != nil { // #nosec G302
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(".", 0o700) }() // #nosec G302
	if err := writeStarter("security_test.go", []string{"GET /a"}, []string{"once_test.go"}, (*os.File).Write); os.Geteuid() != 0 && !errors.Is(err, os.ErrPermission) {
		t.Errorf("read-only: %v", err)
	}
}

func TestStarterOnlyInTests(t *testing.T) {
	out, err := exec.Command("go", "run", "./testdata/realstarter").CombinedOutput()
	if err == nil || !strings.Contains(string(out), "panic: attack: only available in a test binary") {
		t.Errorf("got %v\n%s", err, out)
	}
}

func FuzzStarter(f *testing.F) {
	for _, s := range hostileRoutes {
		f.Add(s, "/x\n")
	}
	f.Add("/", " 0 /")
	f.Fuzz(func(t *testing.T, a, b string) {
		var want []string
		for _, s := range []string{a, b} {
			p, err := parsePattern(s)
			if err != nil {
				if _, err := starter("x", []string{a, b}); err == nil {
					t.Fatalf("%q was accepted", s)
				}
				return
			}
			p, _ = parsePattern(p.String()) // as reports write it, which differs after a leading space
			if p.method != "" && !slices.Contains(want, p.String()) {
				want = append(want, p.String())
			}
		}
		src, err := starter("x", []string{a, b})
		if err != nil {
			t.Fatal(err)
		}
		mustHaveOnly(t, string(src), want)
	})
}

// mustHaveOnly checks that the file is formatted, declares nothing but its two functions, and
// has exactly these rules, all of them empty.
func mustHaveOnly(t *testing.T, src string, rules []string) {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "security_test.go", src, parser.ParseComments)
	if err != nil {
		t.Errorf("it does not parse: %v\n%s", err, src)
		return
	}
	if formatted, err := format.Source([]byte(src)); err != nil || string(formatted) != src {
		t.Errorf("it is not formatted (%v):\n%s", err, src)
	}
	if got := declared(file); !slices.Equal(got, []string{"TestSecurity", "securitySpec"}) {
		t.Errorf("it declares %q", got)
	}
	var got []string
	ast.Inspect(file, func(n ast.Node) bool {
		if kv, ok := n.(*ast.KeyValueExpr); ok {
			if key, ok := kv.Key.(*ast.BasicLit); ok {
				s, err := strconv.Unquote(key.Value)
				rule, isRule := kv.Value.(*ast.CompositeLit)
				if err != nil || !isRule || len(rule.Elts) != 0 {
					t.Errorf("%s does not have an empty rule", key.Value)
				}
				got = append(got, s)
			}
		}
		return true
	})
	want := slices.Sorted(slices.Values(rules))
	if slices.Sort(got); !slices.Equal(got, want) {
		t.Errorf("rules %q, want %q", got, want)
	}
}

func filesIn(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(dir, e.Name())) // #nosec G304
		if err != nil {
			t.Fatal(err)
		}
		out[e.Name()] = string(b)
	}
	return out
}
