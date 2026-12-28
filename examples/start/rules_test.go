package start

import (
	"strings"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/attack"
	"github.com/synt0x-lab/gohardenx/examples/internal/sampletest"
)

// Somebody changes a rule by mistake, and the application follows it. The test reads the same rule.
func TestWrongRule(t *testing.T) {
	sampletest.Faulty(t)
	a := newApp()
	a.rules["GET /admin/users"] = access.SignedIn
	s := spec(a, guarded(t, a))
	s.Snapshot = "testdata/permissions.json"
	attack.Run(t, s)
}

// The permissions of this application are in testdata/permissions.json. No attack succeeds on a rule
// that became wrong, and that file is what shows it.
func TestPermissions(t *testing.T) {
	sampletest.Red(t, "TestWrongRule", "gohardenx: 0 broken, 1 inconclusive,",
		"INCONCLUSIVE  GET /admin/users: the permissions differ from the snapshot",
		"! anna (user): refused -> allowed", "+ rule: every signed-in user", "- rule: role admin")
}

// The same rule was wrong when the snapshot was written. Then the test is green, and only somebody who
// reads the file or the rules sees it. A test with rules of its own finds it. ProveRoutes finds it only
// because the rule no longer needs any role: a rule that is just too wide stays unnoticed there.
func TestWrongFromTheStart(t *testing.T) {
	const file = "security_test.go"
	f := sampletest.Copy(t)
	f.Write(file, sampletest.Stored(t, file))
	f.Replace("app.go", `"GET /admin/users": access.Roles("admin")`, `"GET /admin/users": access.SignedIn`)
	if out, _ := f.Shell(`GOHARDENX_UPDATE=snapshot go test -run '^TestSecurity$' .`); !strings.Contains(out, "the snapshot was written") {
		t.Fatalf("no snapshot:\n%s", out)
	}
	f.Passes("the rule was always wrong")
	if s := f.Read("testdata/permissions.json"); !strings.Contains(s, `{"route": "GET /admin/users", "rule": ["every signed-in user"], "access": [
      {"actor": "anna", "role": "user", "result": "allowed"}`) {
		t.Errorf("the file does not show who gets in:\n%s", s)
	}
	// ProveRoutes names the defence that each route should have. That is written by hand too.
	for _, name := range []string{"defences_test.go", "routes_test.go"} {
		f.Write(name, sampletest.Stored(t, name))
	}
	if out, ok := f.Go("test", "-v", "-run=^TestEachRoute$", "."); ok || !strings.Contains(out, "UNPROVEN  roles:") {
		t.Errorf("ProveRoutes does not notice that the route needs no role:\n%s", out)
	}
	f.Replace(file, "		Rules:      a.rules,\n", `		Rules: access.Rules{
			"GET /account":     access.SignedIn,
			"GET /notes/{id}":  access.Owner("note"),
			"POST /notes/{id}": access.Owner("note"),
			"GET /admin/users": access.Roles("admin"),
		},
`, `	"github.com/synt0x-lab/gohardenx/attack"
`, `	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/attack"
`)
	f.Fails("rules of its own", "BROKEN  GHX-ACCESS-02  GET /admin/users: somebody without the required role gets in")
}

// The files that app.go names are enough in another module.
func TestCopied(t *testing.T) {
	f := sampletest.Copy(t)
	about, _, _ := strings.Cut(f.Read("app.go"), "package start")
	for _, name := range []string{"security_test.go", "defences_test.go", "testdata/permissions.json"} {
		if !strings.Contains(about, name) {
			t.Errorf("app.go does not say that one needs %s", name)
		}
		f.Write(name, sampletest.Stored(t, name))
	}
	if out, ok := f.Go("vet", "."); !ok {
		t.Fatal(out)
	}
	if out, ok := f.Go("test", "-v", "."); !ok || !strings.Contains(out, "--- PASS: TestSecurity") || !strings.Contains(out, "--- PASS: TestDefences") {
		t.Fatal(out)
	}
}
