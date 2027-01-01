package attack

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"
)

// sarifVar is the environment variable with the folder for the results in SARIF 2.1.0, a format that other
// programs read. Each Run, Prove and ProveRoutes writes one file there.
//
// Such a program closes what the last file of a tool had and the new one lacks. So each test is a tool of
// its own, and a file that may lack something has another name, which ends in .partial.sarif.
const sarifVar = "GOHARDENX_SARIF"

const (
	sarifSchema = "https://json.schemastore.org/sarif-2.1.0.json"
	homePage    = "https://github.com/synt0x-lab/gohardenx"
	attacksPage = homePage + "/blob/main/docs/attacks.md"

	mostInTool = 120 // bytes: TriageX cuts the name of a tool after 128, and two could then be the same
	mostInFile = 60  // of the readable part
)

// gitHubPrint is the only fingerprint that GitHub reads. Without it, GitHub makes one from the line, and all routes
// of a test are on the same one.
const gitHubPrint = "primaryLocationLineHash"

// sarifFile is where the result of one call goes.
type sarifFile struct {
	folder string // empty if nothing is written
	tool   string
	base   string // the name of the file without its end
	uri    string // of the test
	line   int
	unsure bool // another test may have the same name
}

// openSarif takes away what an earlier run of this test left, so that nobody takes that for the result of
// this one if it does not come to its end. It fails the test if the folder cannot be used.
func openSarif(t testing.TB) *sarifFile {
	t.Helper()
	f := &sarifFile{}
	folder := os.Getenv(sarifVar)
	if folder == "" {
		return f
	}
	info, _ := debug.ReadBuildInfo()
	frames := framesHere()
	f.uri, f.line = calledFrom(frames, t.Name(), info)
	pkg, sure := testPackage(frames, builtPackage(info), t.Name())
	f.unsure = !sure
	opening.Lock() // the first call must not remove what the second one wrote already
	defer opening.Unlock()
	number := callOf(t, pkg+"."+t.Name(), sure)
	err := f.name(pkg, t.Name(), number)
	if err == nil {
		err = f.clean(folder, number == 1, func(n int) string {
			var next sarifFile
			_ = next.name(pkg, t.Name(), n)
			return next.base
		})
	}
	if err != nil {
		noSarif(t, err)
		return f
	}
	f.folder = folder
	return f
}

func noSarif(t testing.TB, err error) {
	t.Helper()
	t.Errorf("gohardenx: %s: no file was written: %v", sarifVar, err)
	summarize(t, t.Name(), nil, sarifVar+": no file was written: "+shortLine(err.Error(), mostInText))
}

var opening sync.Mutex

// calls counts the calls in each test that runs now.
var calls = struct {
	sync.Mutex
	of map[string]int
}{of: map[string]int{}}

// callOf returns 1 for the first call in this test, and so on. With -count, each run of the test begins anew,
// unless nobody knows that it is the same test.
func callOf(t testing.TB, name string, sure bool) int {
	calls.Lock()
	defer calls.Unlock()
	if calls.of[name] == 0 && sure {
		func() {
			defer func() { _ = recover() }() // a testing.TB that has no test behind it
			t.Cleanup(func() {
				calls.Lock()
				defer calls.Unlock()
				delete(calls.of, name)
			})
		}()
	}
	calls.of[name]++
	return calls.of[name]
}

var notInFile = regexp.MustCompile(`[^A-Za-z0-9_.-]+`)

// name sets the names of the tool and of the file. The sum makes that of the file another one for each call,
// also where a disk takes big and small letters for the same.
func (f *sarifFile) name(pkg, test string, number int) error {
	if pkg == "" {
		return errors.New("go does not say which package this is; give go test the package, such as ./app, and not the names of its files")
	}
	full := pkg + "." + test
	if number > 1 {
		full += fmt.Sprintf(" (%d)", number) // the name of a test has no space
	}
	sum := sha256.Sum256([]byte(full))
	id := hex.EncodeToString(sum[:8])
	f.tool = "GoHardenX " + full
	if len(f.tool) > mostInTool {
		f.tool = atMost(f.tool, mostInTool-len(id)-1) + " " + id
	}
	f.base = "gohardenx-" + atMost(notInFile.ReplaceAllString(path.Base(pkg)+"."+strings.ReplaceAll(test, "/", "_"), "_"), mostInFile) + "-" + id
	return nil
}

// atMost returns the first bytes of the text, and no half character.
func atMost(s string, most int) string {
	if len(s) <= most {
		return s
	}
	for !utf8.RuneStart(s[most]) {
		most--
	}
	return s[:most]
}

// clean creates the folder and removes the old files: those of this call, and with the first call of a test
// also those of its later ones, which may not come this time.
func (f *sarifFile) clean(folder string, first bool, baseOf func(number int) string) error {
	if !filepath.IsAbs(folder) {
		return fmt.Errorf(`%q is not a full path, and go test runs each package in its own folder; write %s="$PWD/%s"`, folder, sarifVar, filepath.ToSlash(folder))
	}
	if err := os.MkdirAll(folder, 0o755); err != nil { // #nosec G301 -- other steps of CI read it
		return err
	}
	bases := []string{f.base}
	for n := 2; first; n++ {
		next := baseOf(n)
		if !exists(filepath.Join(folder, next+wholeEnd)) && !exists(filepath.Join(folder, next+partialEnd)) {
			break
		}
		bases = append(bases, next)
	}
	for _, base := range bases {
		for _, end := range []string{wholeEnd, partialEnd} {
			if err := os.Remove(filepath.Join(folder, base+end)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("the one of an earlier run is still there: %w", err)
			}
		}
	}
	return nil
}

const (
	wholeEnd   = ".sarif"
	partialEnd = ".partial.sarif"
)

func exists(name string) bool {
	_, err := os.Lstat(name)
	return err == nil
}

// save writes the file. It fails the test if that does not work, so that nobody waits for a file in vain.
// r is nil if the application was not attacked to the end. Then there is no file, and what other programs
// know stays as it is. It returns a line for the log.
func (f *sarifFile) save(t testing.TB, r *report, trace *Trace) string {
	t.Helper()
	if f.folder == "" || r == nil {
		return ""
	}
	if names := trace.names(); len(names) > 0 {
		return sarifVar + ": no file was written, because this is not the real application: it runs code that takes the place of a defence " + inParens(names) + "\n"
	}
	info, _ := debug.ReadBuildInfo()
	name, more := f.base+wholeEnd, ""
	switch {
	case f.unsure:
		name, more = f.base+partialEnd, ". The package and the one beside it that ends in _test can both have a test of this name, and nothing tells which one this is. "+
			"Give one of them another name, or call this from a _test.go file. Upload it as a partial result"
	case !r.whole():
		name, more = f.base+partialEnd, ". Not everything was judged, so what is missing in it is not repaired. Upload it as a partial result"
	}
	if err := placeFile(filepath.Join(f.folder, name), string(f.sarif(r, releaseOf(info))), (*os.File).WriteString); err != nil {
		noSarif(t, err)
		return ""
	}
	return sarifVar + ": wrote " + name + more + "\n"
}

// whole reports whether everything that the Spec names was judged. Only then is a finding that is missing now
// one that was repaired. On a route without a rule, no attack was tried.
func (r *report) whole() bool {
	return r.held > 0 && !slices.ContainsFunc(slices.Concat(r.findings, r.accepted, r.inBaseline), func(f *finding) bool {
		return f.verdict != broken || f.coverage || middleOf(f.id) == "RULE"
	})
}

// middleOf returns the middle of an ID, such as ACCESS.
func middleOf(id string) string {
	parts := strings.Split(id, "-")
	return parts[min(1, len(parts)-1)]
}

// releaseOf returns the version of gohardenx in this test binary, if it is a released one.
func releaseOf(info *debug.BuildInfo) string {
	if info == nil {
		return ""
	}
	for _, m := range info.Deps {
		if m.Path+"/attack" != homePackage {
			continue
		}
		if m.Replace != nil {
			m = m.Replace
		}
		return strings.TrimPrefix(m.Version, "v")
	}
	return ""
}

// framesHere returns the calls that led here, from the nearest one on.
func framesHere() []runtime.Frame {
	pc := make([]uintptr, 512)
	frames := runtime.CallersFrames(pc[:runtime.Callers(2, pc)])
	var out []runtime.Frame
	for {
		f, more := frames.Next()
		out = append(out, f)
		if !more {
			return out
		}
	}
}

// functionOf splits the name that Go gives a function, such as example.test/shop/v2%2ex.TestShop.func1.
func functionOf(f runtime.Frame) (pkg, name string) {
	full, _, _ := strings.Cut(f.Function, "[") // a type may have a slash
	last := strings.LastIndexByte(full, '/') + 1
	pkg, name, _ = strings.Cut(full[last:], ".")
	pkg = full[:last] + pkg
	if plain, err := url.PathUnescape(pkg); err == nil {
		pkg = plain
	}
	return pkg, name
}

// testPackage returns the package that the test is in: that of the folder, or the one beside it that ends in
// _test. Go puts both into one program, and a test in each can have the same name. If nothing tells which one
// it is, it returns neither.
func testPackage(frames []runtime.Frame, pkg, test string) (of string, sure bool) {
	if pkg == "" {
		return "", true // there is no file then
	}
	first, _, _ := strings.Cut(test, "/")
	beside := pkg + "_test"
	if slices.ContainsFunc(frames, func(f runtime.Frame) bool { p, _ := functionOf(f); return p == beside }) {
		return beside, true
	}
	// A function that is not the test says nothing: one that a _test.go file exports is there for both.
	if slices.ContainsFunc(frames, func(f runtime.Frame) bool {
		p, name := functionOf(f)
		return p == pkg && (name == first || strings.HasPrefix(name, first+"."))
	}) {
		return pkg, true
	}
	if at := testsNamed(startFolder, first); len(at) == 1 {
		if _, ok := at[true]; ok {
			return beside, true
		}
		return pkg, true
	}
	return pkg + "(_test)", false
}

// testsNamed returns where the folder has a test of this name. The key is true for the package that ends in _test.
func testsNamed(folder, test string) map[bool]token.Position {
	at := map[bool]token.Position{}
	files, _ := os.ReadDir(folder) // a binary may run without its source
	for _, e := range files {
		if !strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		set := token.NewFileSet()
		f, err := parser.ParseFile(set, filepath.Join(folder, e.Name()), nil, parser.SkipObjectResolution)
		if err != nil {
			continue
		}
		for _, d := range f.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Name.Name == test {
				at[strings.HasSuffix(f.Name.Name, "_test")] = set.Position(fn.Pos())
			}
		}
	}
	return at
}

// calledFrom returns the place of the test for other programs. That is the nearest test file that led to the
// call, and if there is none, the nearest other file of the repository: Run may be in a helper that t.Run or go
// calls. The name begins at the root of the repository: a full path has the name of the user in it.
func calledFrom(frames []runtime.Frame, test string, info *debug.BuildInfo) (uri string, line int) {
	address := func(name string) string { return (&url.URL{Path: name}).EscapedPath() }
	for _, f := range frames {
		if strings.HasSuffix(f.File, "_test.go") {
			return address(inRepository(f.File, builtPackage(info), info)), f.Line
		}
	}
	for _, f := range frames {
		if name := ownSource(f, info); name != "" && f.Line > 0 {
			return address(name), f.Line
		}
	}
	first, _, _ := strings.Cut(test, "/")
	at := testsNamed(startFolder, first)
	for _, beside := range []bool{false, true} {
		if p, ok := at[beside]; ok {
			return address(inRepository(p.Filename, builtPackage(info), info)), p.Line
		}
	}
	return address(inRepository("go.mod", "", info)), 1
}

// ownSource returns the path of a file that is no test, or nothing if it is of gohardenx, of Go or of another module.
func ownSource(f runtime.Frame, info *debug.BuildInfo) string {
	pkg, _ := functionOf(f)
	if pkg == homePackage {
		return ""
	}
	if root := rootOf(startFolder); root != "" && filepath.IsAbs(f.File) && exists(f.File) {
		if rel, err := filepath.Rel(root, f.File); err == nil && filepath.IsLocal(rel) {
			// A cache of modules, which has an @ in each of its folders, and vendor may be in the repository.
			if name := filepath.ToSlash(rel); !strings.Contains(name, "@") && !strings.Contains("/"+name, "/vendor/") {
				return name
			}
		}
	}
	if _, ok := folderOf(pkg, info); !ok {
		return ""
	}
	return inRepository(f.File, pkg, info)
}

const homePackage = "github.com/synt0x-lab/gohardenx/attack"

// folderOf returns the folder of a package in the module that is tested, and false if it is in another one.
func folderOf(pkg string, info *debug.BuildInfo) (string, bool) {
	if info == nil || info.Main.Path == "" {
		return "", false
	}
	in := func(module string) bool { return pkg == module || strings.HasPrefix(pkg, module+"/") }
	if !in(info.Main.Path) || slices.ContainsFunc(info.Deps, func(m *debug.Module) bool {
		return len(m.Path) > len(info.Main.Path) && in(m.Path) // a module in the folder of another one
	}) {
		return "", false
	}
	return strings.TrimPrefix(strings.TrimPrefix(pkg, info.Main.Path), "/"), true
}

// inRepository returns the path of a source file of the package from the root of the repository on, with slashes.
// If that is not on this computer, it begins at the root of the module.
func inRepository(file, pkg string, info *debug.BuildInfo) string {
	folder, _ := folderOf(pkg, info)
	base := path.Base(filepath.ToSlash(file))
	if !filepath.IsAbs(file) || !exists(file) { // with -trimpath, it begins with the module
		if module := above(startFolder, "go.mod"); module != "" {
			file = filepath.Join(module, filepath.FromSlash(folder), base)
		}
	}
	if filepath.IsAbs(file) && exists(file) {
		if root := rootOf(filepath.Dir(file)); root != "" {
			if rel, err := filepath.Rel(root, file); err == nil {
				return filepath.ToSlash(rel)
			}
		}
	}
	return path.Join(folder, base)
}

// startFolder is that of the package, because go test starts there. A test may leave it.
var startFolder, _ = os.Getwd()

// rootOf returns the root of the repository that the folder is in, or that of the module if it is in none.
func rootOf(folder string) string {
	if root := above(folder, ".git"); root != "" {
		return root
	}
	return above(folder, "go.mod")
}

// above returns the nearest folder that has this, from the given one upwards.
func above(folder, name string) string {
	for at := folder; ; at = filepath.Dir(at) {
		if exists(filepath.Join(at, name)) {
			return at
		}
		if at == filepath.Dir(at) {
			return ""
		}
	}
}

// These are the parts of SARIF that the file has.
type (
	sarifLog struct {
		Schema  string     `json:"$schema"`
		Version string     `json:"version"`
		Runs    []sarifRun `json:"runs"`
	}
	sarifRun struct {
		Tool struct {
			Driver sarifDriver `json:"driver"`
		} `json:"tool"`
		Results []*sarifResult `json:"results"`
	}
	sarifDriver struct {
		Name    string      `json:"name"`
		Version string      `json:"semanticVersion,omitempty"`
		Info    string      `json:"informationUri"`
		Rules   []sarifRule `json:"rules"`
	}
	sarifRule struct {
		ID         string     `json:"id"`
		Short      sarifText  `json:"shortDescription"`
		Full       sarifText  `json:"fullDescription"`
		Help       sarifText  `json:"help"`
		HelpURI    string     `json:"helpUri"`
		Default    sarifLevel `json:"defaultConfiguration"`
		Properties struct {
			Tags []string `json:"tags"`
		} `json:"properties"`
	}
	sarifLevel struct {
		Level string `json:"level"`
	}
	sarifText struct {
		Text string `json:"text"`
	}
	sarifResult struct {
		RuleID       string             `json:"ruleId"`
		RuleIndex    int                `json:"ruleIndex"`
		Level        string             `json:"level"`
		Message      sarifText          `json:"message"`
		Locations    []sarifLocation    `json:"locations"`
		Prints       map[string]string  `json:"partialFingerprints"`
		Suppressions []sarifSuppression `json:"suppressions,omitempty"`
	}
	sarifLocation struct {
		Physical struct {
			Artifact struct {
				URI string `json:"uri"`
			} `json:"artifactLocation"`
			Region struct {
				Line int `json:"startLine"`
			} `json:"region"`
		} `json:"physicalLocation"`
		Logical []sarifRoute `json:"logicalLocations,omitempty"`
	}
	sarifRoute struct {
		Name string `json:"fullyQualifiedName"`
		Kind string `json:"kind"`
	}
	sarifSuppression struct {
		Kind   string `json:"kind"`
		Status string `json:"status"`
		Why    string `json:"justification"`
	}
)

// sarif returns the report in SARIF 2.1.0, with one result for each attack and route. It has the texts of
// the report and no others. INCONCLUSIVE is no result: it is no hole, but would be counted as one.
func (f *sarifFile) sarif(r *report, release string) []byte {
	split := *r
	split.splitNoRule()
	run := sarifRun{Results: []*sarifResult{}}
	run.Tool.Driver = sarifDriver{Name: f.tool, Version: release, Info: homePage, Rules: []sarifRule{}}
	driver := &run.Tool.Driver
	byPrint := map[string]*sarifResult{}
	add := func(g *finding, accepted string) {
		if g.verdict != broken {
			return
		}
		// What may differ from one run to the next, such as the status and the actors, is not in it.
		sum := sha256.Sum256([]byte(strings.Join([]string{f.tool, g.id, g.route}, "\x00")))
		print := hex.EncodeToString(sum[:])
		var text strings.Builder
		g.write(&text)
		if old := byPrint[print]; old != nil {
			old.Message.Text += "\n\n" + strings.TrimSpace(text.String())
			if len(old.Suppressions) > 0 { // if not, a part of it is open, because what is open comes first
				old.Suppressions = append(old.Suppressions, sarifSuppression{"external", "accepted", accepted})
			}
			return
		}
		e := attackByID(g.id)
		at := slices.IndexFunc(driver.Rules, func(rule sarifRule) bool { return rule.ID == g.id })
		if at < 0 {
			at = len(driver.Rules)
			driver.Rules = append(driver.Rules, e.sarif())
		}
		one := &sarifResult{RuleID: g.id, RuleIndex: at, Level: driver.Rules[at].Default.Level, Message: sarifText{strings.TrimSpace(text.String())},
			Locations: make([]sarifLocation, 1), Prints: map[string]string{"gohardenx/v1": print, gitHubPrint: print}}
		place := &one.Locations[0]
		place.Physical.Artifact.URI, place.Physical.Region.Line = f.uri, f.line
		for _, route := range append(without([]string{g.route}, []string{""}), g.routes...) {
			place.Logical = append(place.Logical, sarifRoute{route, "resource"})
		}
		if accepted != "" {
			one.Suppressions = []sarifSuppression{{"external", "accepted", accepted}}
		}
		byPrint[print] = one
		run.Results = append(run.Results, one)
	}
	for _, g := range split.findings {
		add(g, "")
	}
	for _, g := range r.accepted {
		add(g, oneLine(g.exception.Reason)+" (until "+g.exception.Until+")")
	}
	for _, g := range r.inBaseline {
		add(g, "accepted by "+r.baselineFile+" until "+r.baseline.Until)
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	_ = enc.Encode(sarifLog{sarifSchema, "2.1.0", []sarifRun{run}}) // only strings and numbers
	return b.Bytes()
}

// sarif describes the attack for other programs.
func (e *entry) sarif() sarifRule {
	out := sarifRule{ID: e.ID, Short: sarifText{e.Title}, Full: sarifText{e.Proves}, Help: sarifText{e.Repair},
		HelpURI: attacksPage + "#" + strings.ToLower(e.ID), Default: sarifLevel{"error"}}
	if slices.Contains([]string{"HEADER", "COOKIE", "CACHE", "RULE"}, middleOf(e.ID)) {
		out.Default.Level = "warning"
	}
	out.Properties.Tags = []string{"security"}
	for _, c := range e.CWE {
		out.Properties.Tags = append(out.Properties.Tags, "external/cwe/"+strings.ToLower(c))
	}
	return out
}
