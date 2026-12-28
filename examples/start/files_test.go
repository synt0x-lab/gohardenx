package start

import (
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/attack"
	"github.com/synt0x-lab/gohardenx/examples/internal/sampletest"
)

// The permissions of this application are in testdata/permissions.json. A change of them is
// a change of that file, which a reviewer sees.
func TestPermissions(t *testing.T) {
	s := spec(newApp())
	s.Snapshot = "testdata/permissions.json"
	attack.Run(t, s)
}

// The rule and the code are wrong together.
func TestWiderRule(t *testing.T) {
	sampletest.Faulty(t)
	a := newApp()
	a.ownsNote = func(u user, n note) bool { return n.owner == u.name || u.role == "admin" }
	s := spec(a)
	s.Rules["GET /notes/{id}"] = access.AnyOf(access.Owner("note"), access.Roles("admin"))
	s.Rules["POST /notes/{id}"] = s.Rules["GET /notes/{id}"]
	s.Snapshot = "testdata/permissions.json"
	attack.Run(t, s)
}

// docs/files.md shows real output. The line about the baseline is in TestFilesStepByStep.
const acceptedLine = "gohardenx: 0 broken, 0 inconclusive, 25 checks held, 2 accepted by the baseline"

func TestFilesPage(t *testing.T) {
	out, _ := exec.Command(os.Args[0], "-test.run=^TestWiderRule$", "-test.v", "-fixture").CombinedOutput() // #nosec G204
	real, n := trim(string(out))+"\n"+acceptedLine, 0
	for i, part := range strings.Split(sampletest.Stored(t, "../../docs/files.md"), "\n```") {
		text, ok := strings.CutPrefix(part, "text\n")
		if i%2 == 0 || !ok {
			continue
		}
		n++
		if text = strings.TrimSpace(trim(text)); !strings.Contains(real, text) {
			t.Errorf("this is not real output:\n%s\nbut this is:\n%s", text, real)
		}
	}
	if n != 2 {
		t.Errorf("the page has %d outputs", n)
	}
}

// What somebody does with an application that has holes, only by copying the lines that the
// report asks for. The test has a name that a shell and -run could misunderstand, and it
// needs a build tag.
func TestFilesStepByStep(t *testing.T) {
	const file, name = "security_test.go", `my app/(beta) it's $HOME [x|y]`
	const tags = "-tags=integration,mysql"
	f := sampletest.Copy(t)
	f.Write(file, "//go:build integration\n\n"+sampletest.Stored(t, file))
	f.Replace(file, `func TestSecurity(t *testing.T) { attack.Run(t, spec(newApp())) }`, "func TestSecurity(t *testing.T) {\n\tt.Run(`"+name+"`, func(t *testing.T) {\n"+
		"\t\ts := spec(newApp())\n\t\ts.Snapshot, s.Baseline = \"testdata/permissions.json\", \"testdata/baseline.json\"\n\t\tattack.Run(t, s)\n\t})\n}\n\nfunc TestOther(t *testing.T) { t.Fatal(\"another test ran\") }")
	const right, wrong = "ownsNote: func(u user, n note) bool { return n.owner == u.name }", "ownsNote: func(user, note) bool { return true }"
	f.Replace("app.go", right, wrong)
	run := func(green bool, want ...string) string {
		t.Helper()
		out, ok := f.Shell("go test " + tags + " -v -run '^TestSecurity$' .")
		if ok != green {
			t.Fatalf("green: %v, want %v\n%s", ok, green, out)
		}
		for _, s := range want {
			if !strings.Contains(out, s) {
				t.Fatalf("missing %q in\n%s", s, out)
			}
		}
		return out
	}
	// copied runs the line for one of the files, which must write it and be red.
	copied := func(out, kind string) {
		t.Helper()
		line := regexp.MustCompile(`GOHARDENX_UPDATE=` + kind + ` go test .*? \.`).FindString(out)
		if !strings.Contains(line, "-tags 'integration,mysql'") {
			t.Fatalf("no line to copy, or without the tags: %q in\n%s", line, out)
		}
		if out, ok := f.Shell(line); ok || !strings.Contains(out, "the "+kind+" was written") || strings.Contains(out, "another test ran") {
			t.Fatalf("%s\n%s", line, out)
		}
	}

	// The line in the summary of GitHub Actions works too, from the folder of any package of the module.
	f.Write("summary.md", "")
	if out, ok := f.Shell("GITHUB_ACTIONS=true GITHUB_STEP_SUMMARY=\"$PWD/summary.md\" go test " + tags + " -run '^TestSecurity$' ."); ok {
		t.Fatalf("not red:\n%s", out)
	}
	_, line, _ := strings.Cut(f.Read("summary.md"), "\nrun again: ")
	line, _, _ = strings.Cut(line, "\n")
	if out, ok := f.Shell("mkdir empty; cd empty; " + line + " -v"); ok || !strings.Contains(out, "--- FAIL: TestSecurity/my_app/") || strings.Contains(out, "another test ran") {
		t.Fatalf("this line does not run the test: %q\n%s", line, out)
	}

	out := run(false, "2 broken, 2 inconclusive", "the baseline does not exist", "the snapshot does not exist")
	copied(out, "baseline")
	copied(run(false, "0 broken, 1 inconclusive", "2 accepted by the baseline"), "snapshot")
	if out, ok := f.Shell("touch -t 202601010000 testdata/*.json"); !ok { // go test does not cache what read a new file
		t.Fatal(out)
	}
	run(true, acceptedLine)
	if out := run(true); !strings.Contains(out, "(cached)") {
		t.Errorf("not from the cache of go test, so the next lines prove nothing:\n%s", out)
	}
	snap := f.Read("testdata/permissions.json")
	f.Replace("testdata/permissions.json", `"actor": "root", "role": "admin", "result": "allowed"}
    ]},
    {"route": "GET /admin/users"`, `"actor": "root", "role": "admin", "result": "refused"}
    ]},
    {"route": "GET /admin/users"`)
	run(false, "! root (admin): refused -> allowed") // the cache notices the other file
	f.Write("testdata/permissions.json", snap)

	// The holes are repaired. First the baseline, then the snapshot.
	f.Replace("app.go", wrong, right)
	out = run(false, "0 broken, 1 inconclusive", "the baseline lists what was not found any more", "Not compared, because of the findings above:")
	copied(out, "baseline")
	copied(run(false, "the permissions differ from the snapshot", "- accepted: GHX-ACCESS-04", "! anna (user), of another user: BROKEN: gets in -> refused"), "snapshot")
	run(true, "Nothing is left in this baseline")
	if got := f.Read("testdata/permissions.json"); got != sampletest.Stored(t, "testdata/permissions.json") {
		t.Errorf("another snapshot than that of TestPermissions:\n%s", got)
	}
	if _, err := os.Stat("testdata/baseline.json"); err == nil {
		t.Error("the test wrote into the repository")
	}
}
