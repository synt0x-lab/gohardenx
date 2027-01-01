package attack

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// WriteAgentRules writes rules for coding agents into a new file, such as AGENTS.md. They say how to check a
// change, what a new route needs, and that nobody makes a red test green by weakening it. Call it once, from a
// test:
//
//	func TestAgentRules(t *testing.T) { attack.WriteAgentRules(t, "../AGENTS.md") }
//
// The name begins at the folder of the test, and may go up to the root of the repository, where most agents look
// for such a file. Its folder must be there.
//
// WriteAgentRules never changes a file that exists, whoever wrote it. It then shows the part to add by hand. Big
// and small letters are the same here, as they are on some disks.
//
// The test that calls WriteAgentRules always fails, also when the file was written, so that the call is not
// left behind. Read the file, add what is special about your application, and remove the call.
func WriteAgentRules(t *testing.T, file string) {
	t.Helper()
	onlyInTests()
	there, err := writeAgentRules(file, (*os.File).WriteString)
	switch {
	case err != nil:
		t.Errorf("gohardenx: %v; nothing was written", err)
	case there != "":
		t.Errorf("gohardenx: %s exists already, and was not changed. Add this part to it if it is not there, and remove the call of WriteAgentRules:\n\n%s", there, agentRules)
	default:
		t.Errorf("gohardenx: wrote %s. Read it, add what is special about your application, and remove the call of WriteAgentRules", file)
	}
}

var agentFile = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*\.md$`)

// writeAgentRules creates the file, or leaves nothing behind. If there is a file with that name, it returns it.
func writeAgentRules(file string, write func(*os.File, string) (int, error)) (there string, err error) {
	folder, name := filepath.Split(file)
	if filepath.IsAbs(file) || !agentFile.MatchString(name) {
		return "", fmt.Errorf("%q must be the name of a .md file, with the way from the folder of this test to it, such as ../AGENTS.md", file)
	}
	if folder == "" {
		folder = "."
	}
	// The folder may be a link, so what counts is where it leads.
	real, err := filepath.EvalSymlinks(folder)
	if err != nil {
		return "", fmt.Errorf("the folder of %q is not there: %w", file, err)
	}
	if real, err = filepath.Abs(real); err != nil {
		return "", err
	}
	here, err := filepath.EvalSymlinks(".")
	if err == nil {
		here, err = filepath.Abs(here)
	}
	if err != nil {
		return "", err
	}
	root := rootOf(here)
	if root == "" {
		return "", errors.New("the folder of this test is in no repository and in no module")
	}
	if rel, err := filepath.Rel(root, real); err != nil || !filepath.IsLocal(rel) {
		return "", fmt.Errorf("%q is outside of this repository", file)
	}
	entries, err := os.ReadDir(real)
	if err != nil {
		return "", err
	}
	for _, e := range entries {
		if strings.EqualFold(e.Name(), name) { // also a link that leads nowhere
			return filepath.Join(folder, e.Name()), nil
		}
	}
	path := filepath.Join(real, name)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644) // #nosec G302 G304 -- a page of the repository
	if err != nil {
		return "", err
	}
	_, err = write(f, "# Rules for coding agents\n\n"+agentRules)
	if err = errors.Join(err, f.Close()); err != nil {
		return "", errors.Join(err, os.Remove(path))
	}
	return "", nil
}

// agentRules is for every application. It names no route, no file and no test, because it cannot know them.
const agentRules = `## Security tests

The tests of this application attack it with [GoHardenX](https://github.com/synt0x-lab/gohardenx). They say who may do
what. Make the code fit them, and not the other way round.

### Check your work

In the folder that has ` + "`go.mod`" + `:

` + "```sh\ngo vet ./... && go test ./...\n```" + `

It must be green before you say that you are done.

### A new or changed route

1. Who may use it? If the task does not say so, ask the user. Take the narrowest rule that works.
2. Check the permission on the server. Each query for an object of a user also asks for its owner.
3. Add the route to the test that calls ` + "`attack.Run`" + `: a line in ` + "`Rules`" + `, and an entry in ` + "`Requests`" + ` with a text in ` + "`Shows`" + `
   that only a successful answer has, and with a ` + "`Body`" + ` if the route writes. A new kind of object needs an entry in
   ` + "`Objects`" + `.
4. If a test calls ` + "`attack.Prove`" + ` or ` + "`attack.ProveRoutes`" + `, add the route to the defence that holds it there.
5. If the test has a snapshot, and the change of permissions is what the user asked for, run the line with
   ` + "`GOHARDENX_UPDATE=snapshot`" + ` from the report. Then show the user the difference in that file, because no test can
   notice a wrong rule.

### If a test is red

- ` + "`BROKEN`" + ` is an attack that succeeded. Repair the application.
- ` + "`INCONCLUSIVE`" + ` means that the test could not judge. Repair the test data, such as a body in ` + "`Requests`" + `.
- ` + "`UNGUARDED`" + ` or ` + "`UNPROVEN`" + ` means that no attack notices a missing defence. Name the right defence for the route.
- **Never make a test green** by updating the snapshot or the baseline, by a wider rule, by ` + "`Off`, `Exceptions`" + `,
  ` + "`LeftOut`, `NotChecked` or `Unproven`" + `, or by a weaker test. If you think that one of these is right, ask the user
  first.
`
