package attack

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// agentModule is a small repository with an application in a folder of a module.
func agentModule(t *testing.T) (dir string) {
	t.Helper()
	dir = t.TempDir()
	writeText(t, filepath.Join(dir, ".git", "HEAD"), "")
	writeText(t, filepath.Join(dir, "web", "go.mod"), "module example.test/web\n")
	writeText(t, filepath.Join(dir, "web", "app", "app.go"), "package app\n")
	t.Chdir(filepath.Join(dir, "web", "app"))
	return dir
}

func TestAgentRulesNew(t *testing.T) {
	for _, file := range []string{"AGENTS.md", "../AGENTS.md", "../../AGENTS.md", "./../../CLAUDE.md", "../app/rules.for-agents_1.md"} {
		dir := agentModule(t)
		before := filesAround(t, dir)
		if there, err := writeAgentRules(file, (*os.File).WriteString); there != "" || err != nil {
			t.Errorf("%s: %q, %v", file, there, err)
			continue
		}
		text := readText(t, file)
		if text != "# Rules for coding agents\n\n"+agentRules || len(filesAround(t, dir)) != len(before)+1 {
			t.Errorf("%s has\n%s", file, text)
		}
	}
}

// Whoever wrote a file, and whatever it is, it stays as it is.
func TestAgentRulesNeverReplace(t *testing.T) {
	for _, name := range []string{"AGENTS.md", "agents.md", "Agents.MD"} {
		dir := agentModule(t)
		file := filepath.Join(dir, name)
		writeText(t, file, "our own rules")
		there, err := writeAgentRules("../../AGENTS.md", (*os.File).WriteString)
		if err != nil || there != filepath.Join("..", "..", name) || readText(t, file) != "our own rules" || len(filesAround(t, dir)) != 4 {
			t.Errorf("%s: %q, %v, files %q", name, there, err, filesAround(t, dir))
		}
	}
	dir := agentModule(t)
	if err := os.Mkdir(filepath.Join(dir, "AGENTS.md"), 0o700); err != nil {
		t.Fatal(err)
	}
	if there, err := writeAgentRules("../../AGENTS.md", (*os.File).WriteString); err != nil || there == "" {
		t.Errorf("a folder: %q, %v", there, err)
	}
	outside := t.TempDir()
	for what, target := range map[string]string{"to a file": filepath.Join(outside, "real.md"), "that leads nowhere": filepath.Join(outside, "nowhere.md")} {
		dir := agentModule(t)
		writeText(t, filepath.Join(outside, "real.md"), "text")
		if err := os.Symlink(target, filepath.Join(dir, "AGENTS.md")); err != nil {
			t.Skipf("the rest needs a symbolic link, which Windows only allows to some users: %v", err)
		}
		there, err := writeAgentRules("../../AGENTS.md", (*os.File).WriteString)
		if err != nil || there == "" || readText(t, filepath.Join(outside, "real.md")) != "text" || len(filesAround(t, outside)) != 1 {
			t.Errorf("a link %s: %q, %v, files %q", what, there, err, filesAround(t, outside))
		}
	}
	// A folder that is a link out of the repository.
	agentModule(t)
	if err := os.Symlink(outside, "docs"); err != nil {
		t.Fatal(err)
	}
	if _, err := writeAgentRules("docs/AGENTS.md", (*os.File).WriteString); err == nil || !strings.Contains(err.Error(), "is outside of this repository") || len(filesAround(t, outside)) != 1 {
		t.Errorf("a folder that leads outside: %v", err)
	}
}

// Whatever the look before says, the file is only created if it is new.
func TestAgentRulesAtOnce(t *testing.T) {
	agentModule(t)
	for range 50 {
		var all sync.WaitGroup
		var wrote atomic.Int32
		start := make(chan struct{})
		for range 8 {
			all.Go(func() {
				<-start
				if there, err := writeAgentRules("../AGENTS.md", (*os.File).WriteString); there == "" && err == nil {
					wrote.Add(1)
				} else if there == "" && !errors.Is(err, os.ErrExist) {
					t.Errorf("another error: %v", err)
				}
			})
		}
		close(start)
		all.Wait()
		if wrote.Load() != 1 {
			t.Fatalf("%d calls wrote the same file", wrote.Load())
		}
		if err := os.Remove("../AGENTS.md"); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAgentRulesWrong(t *testing.T) {
	dir := agentModule(t)
	before := filesAround(t, filepath.Dir(dir))
	for file, want := range map[string]string{
		"": "must be the name of a .md file", "AGENTS": "must be the name of a .md file", "app.go": "must be the name of a .md file", "..": "must be the name of a .md file", "../": "must be the name of a .md file",
		".md": "must be the name of a .md file", "a b.md": "must be the name of a .md file", "x\n.md": "must be the name of a .md file",
		filepath.Join(dir, "AGENTS.md"): "must be the name of a .md file",
		"nosuch/AGENTS.md":              "the folder of \"nosuch/AGENTS.md\" is not there", "app.go/AGENTS.md": "app.go/AGENTS.md", "../../../AGENTS.md": "is outside of this repository",
	} {
		if there, err := writeAgentRules(file, (*os.File).WriteString); err == nil || there != "" || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %q, %v", file, there, err)
		}
	}
	full := errors.New("the disk is full")
	for name, write := range map[string]func(*os.File, string) (int, error){
		"full":   func(f *os.File, s string) (int, error) { n, _ := f.WriteString(s[:20]); return n, full },
		"closed": func(f *os.File, s string) (int, error) { n, _ := f.WriteString(s); return n, f.Close() },
	} {
		if _, err := writeAgentRules("../AGENTS.md", write); !errors.Is(err, full) && !errors.Is(err, os.ErrClosed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		if err := os.Mkdir("closed", 0o500); err != nil {
			t.Fatal(err)
		}
		if _, err := writeAgentRules("closed/AGENTS.md", (*os.File).WriteString); !errors.Is(err, os.ErrPermission) {
			t.Errorf("a folder that is closed: %v", err)
		}
	}
	if after := filesAround(t, filepath.Dir(dir)); !slices.Equal(before, after) {
		t.Errorf("something was written: %q", after)
	}
}

// What the file must say. The commands in it run in a new small project.
func TestAgentRulesText(t *testing.T) {
	for _, want := range []string{"`BROKEN`", "`INCONCLUSIVE`", "`UNGUARDED`", "`UNPROVEN`", "ask the user"} {
		if !strings.Contains(agentRules, want) {
			t.Errorf("the rules do not have %q", want)
		}
	}
	_, never, _ := strings.Cut(agentRules, "**Never make a test green**")
	for _, want := range []string{"snapshot", "baseline", "wider rule", "`Off`", "`Exceptions`", "`LeftOut`", "`NotChecked`", "`Unproven`", "weaker test", "ask the user\n  first"} {
		if !strings.Contains(never, want) {
			t.Errorf("it is not forbidden: %q", want)
		}
	}
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	put := func(name, text string) { writeText(t, filepath.Join(dir, name), text) }
	put("go.mod", "module example.test/agents\n\ngo 1.26\n\nrequire github.com/synt0x-lab/gohardenx v0.0.0\n\nreplace github.com/synt0x-lab/gohardenx => "+root+"\n")
	put("app/app.go", "package app\n")
	const once = `package app

import (
	"testing"

	"github.com/synt0x-lab/gohardenx/attack"
)

func TestAgentRules(t *testing.T) { attack.WriteAgentRules(t, "../AGENTS.md") }
`
	put("app/once_test.go", once)
	run := func(name string, args ...string) (string, error) {
		cmd := exec.Command(name, args...) // #nosec G204
		cmd.Dir, cmd.Env = dir, append(os.Environ(), "GOWORK=off", "GOFLAGS=-mod=mod", "GOPROXY=off")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	out, err := run("go", "test", "./...")
	if err == nil || !strings.Contains(out, "gohardenx: wrote ../AGENTS.md. Read it") {
		t.Fatalf("the first call: %v\n%s", err, out)
	}
	text := readText(t, filepath.Join(dir, "AGENTS.md"))
	out, err = run("go", "test", "./...")
	if err == nil || !strings.Contains(out, "AGENTS.md exists already, and was not changed") || !strings.Contains(out, "**Never make a test green**") || readText(t, filepath.Join(dir, "AGENTS.md")) != text {
		t.Errorf("a call that is left behind: %v\n%s", err, out)
	}
	command := regexp.MustCompile("(?s)```sh\n(.*?)```").FindStringSubmatch(text)
	if command == nil {
		t.Fatalf("no command in\n%s", text)
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("the line is for a shell such as bash, and sh is not installed")
	}
	if out, err := run("sh", "-c", command[1]); err == nil {
		t.Errorf("the command does not notice a test that is red:\n%s", out)
	}
	put("app/once_test.go", "package app\n\nimport \"testing\"\n\nfunc TestNothing(*testing.T) {}\n")
	if out, err := run("sh", "-c", command[1]); err != nil || !strings.Contains(out, "ok  \texample.test/agents/app") {
		t.Errorf("the command: %v\n%s", err, out)
	}
}

func TestAgentRulesOnlyInTests(t *testing.T) {
	out, err := exec.Command("go", "run", "./testdata/realagents").CombinedOutput()
	if err == nil || !strings.Contains(string(out), "panic: attack: only available in a test binary") {
		t.Errorf("got %v\n%s", err, out)
	}
}
