package attack

import (
	"errors"
	"fmt"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"
)

// GitHub refuses the whole summary of a step above 1 MiB. gohardenx stops at the half of it, because
// the step may add text of its own, and each package that writes at the same moment can add
// mostOfTest: they do not wait for each other.
const (
	mostInSummary = 512 << 10 // the size of the file, whoever wrote it
	mostOfTest    = 32 << 10
	leastRoom     = 4 << 10 // enough for a test without its findings

	mostInName = 200 // bytes, like the next two
	mostInText = 500
	mostInLine = 2500 // with several names
	mostNames  = 10   // on one line
	mostInList = 20   // lines
)

// summarize adds a failed test to the summary page of a GitHub Actions run: the findings, and not
// the lists of what was not tried. It changes nothing about the result of the test.
//
// A test that expects the failure can catch it with a testing.TB of its own. It has not failed then,
// and nothing is written. The variables are read last: go test keeps those that a green test read,
// and runs the test again when one of them changes. The name of this file changes in each step.
//
// Text from the Spec or the application must go through shortLine before it gets into problems.
func summarize(t testing.TB, again string, r *report, problems ...string) {
	t.Helper()
	if !failed(t) {
		return
	}
	file := os.Getenv("GITHUB_STEP_SUMMARY")
	if os.Getenv("GITHUB_ACTIONS") != "true" || file == "" {
		return
	}
	info, _ := debug.ReadBuildInfo()
	text := head(info, t.Name(), again, r)
	if err := addTo(file, func(room int) string { return section(text, problems, room) }); err != nil {
		t.Logf("gohardenx: the summary of GitHub Actions does not show this failure: %v", err)
	}
}

// failed reports whether the test has failed. A testing.TB that catches failures may have no test
// behind it, and then Failed panics.
func failed(t testing.TB) (yes bool) {
	defer func() { _ = recover() }()
	return t.Failed()
}

// head says which test failed, and how to run it again.
func head(info *debug.BuildInfo, test, again string, r *report) string {
	text := shortLine(test, mostInName)
	if r != nil {
		text += ": " + r.counts()
	}
	command := testCommand(info, again)
	if name := builtPackage(info); name != "" {
		text += "\npackage:   " + shortLine(name, mostInName)
		command += " " + name // go accepts no path that a shell would change
	}
	return text + "\nrun again: " + shortLine(command, mostInText)
}

// builtPackage returns the package of a test binary, or nothing if go does not say it. That is so for
// go test with the names of files.
func builtPackage(info *debug.BuildInfo) string {
	if info == nil {
		return ""
	}
	name, ok := strings.CutSuffix(info.Path, ".test")
	if !ok || name == "command-line-arguments" {
		return ""
	}
	return name
}

// wholeTest is the test to repeat if a part of Prove or ProveRoutes failed. The parts need each other.
func wholeTest(t testing.TB) string {
	name, _, _ := strings.Cut(t.Name(), "/")
	return name
}

// oneAtATime is for the tests of this process: the size must still be true when the text is written.
var oneAtATime sync.Mutex

// addTo appends the text to a file that exists, with one write, because the tests of other packages
// may do the same at this moment. Opening a pipe could wait forever, so it must be a regular file.
func addTo(file string, text func(room int) string) error {
	oneAtATime.Lock()
	defer oneAtATime.Unlock()
	info, err := os.Stat(file)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("GITHUB_STEP_SUMMARY does not name a regular file")
	}
	if info.Size() > mostInSummary-leastRoom {
		return errors.New("there is no room left in it")
	}
	f, err := os.OpenFile(file, os.O_APPEND|os.O_WRONLY, 0) // #nosec G304 -- the runner of GitHub names it
	if err != nil {
		return err
	}
	_, err = f.WriteString(text(mostInSummary - int(info.Size())))
	if closed := f.Close(); err == nil {
		err = closed
	}
	return err
}

// section is what one failed test adds. Outside the code block, it has only fixed sentences and
// numbers. The empty line at the start ends whatever the step wrote before. "text" makes sure that
// the first line of the block does not end another one that the step left open.
func section(head string, problems []string, room int) string {
	const (
		start = "\n\n### gohardenx: a test failed\n\n```text\n"
		end   = "```\n\nThe complete report is in the log of this step."
		full  = " This summary is full: tests that fail after this one are only in the log."
		tail  = len(end) + len(full) + 100 // with the number
	)
	var b strings.Builder
	b.WriteString(start + inBlock(head))
	left := len(problems)
	for _, p := range problems {
		text := "\n" + inBlock(p)
		if b.Len()+len(text)+tail > min(room, mostOfTest) {
			break
		}
		b.WriteString(text)
		left--
	}
	b.WriteString(end)
	switch {
	case left == 1:
		b.WriteString(" 1 more finding is only there.")
	case left > 1:
		fmt.Fprintf(&b, " %d more findings are only there.", left)
	}
	if room-b.Len()-len(full) < leastRoom {
		b.WriteString(full)
	}
	return b.String() + "\n"
}

// inBlock makes each line harmless in a code block of Markdown. A line that begins with a fence
// ends the block, unless at least four spaces are before it.
func inBlock(text string) string {
	var b strings.Builder
	for line := range strings.SplitSeq(strings.Trim(text, "\n"), "\n") {
		if rest, ok := strings.CutPrefix(line, "\t"); ok {
			line = "    " + rest
		}
		line = shortLine(line, mostInLine)
		if s := strings.TrimLeft(line, " "); strings.HasPrefix(s, "```") || strings.HasPrefix(s, "~~~") {
			line = "    " + line
		}
		b.WriteString(line + "\n")
	}
	return b.String()
}

// shortLine is the text on one line, with numbers for characters that cannot be seen, and shortened.
func shortLine(s string, most int) string {
	var b strings.Builder
	for _, c := range s {
		text := string(c)
		switch {
		case c == '\n' || c == '\r' || c == '\t':
			text = " "
		case !strconv.IsPrint(c):
			text = fmt.Sprintf(`\u%04x`, c)
		}
		if b.Len()+len(text) > most-utf8.RuneLen('…') {
			return b.String() + "…"
		}
		b.WriteString(text)
	}
	return b.String()
}

// few returns at most so many of the texts, each on one line, and how many more there are.
func few(list []string, most int) []string {
	var out []string
	for i, s := range list {
		if i == most {
			return append(out, fmt.Sprintf("and %d more", len(list)-most))
		}
		out = append(out, shortLine(s, mostInName))
	}
	return out
}

// brief returns the findings that made the test red, in the order of the report.
func (r *report) brief() []string {
	var out []string
	for _, v := range []verdict{broken, inconclusive} {
		for _, f := range r.shown(v) {
			g := *f
			g.route, g.title = shortLine(f.route, mostInName), shortLine(f.title, mostInText)
			g.evidence, g.repeat = shortLine(f.evidence, mostInText), shortLine(f.repeat, mostInText)
			g.inFile, g.news = shortLine(f.inFile, mostInText), shortLine(f.news, mostInText)
			g.actors, g.routes, g.list = few(f.actors, mostNames), few(f.routes, mostNames), few(f.list, mostInList)
			var b strings.Builder
			g.write(&b)
			out = append(out, b.String())
		}
	}
	return out
}

// briefWithout adds the findings of an application without a defence to what is wrong with the
// proof. There, an attack that succeeds is no hole of the real application.
func (r *report) briefWithout(problems ...string) []string {
	found := r.brief()
	if len(found) > 0 {
		last := &problems[len(problems)-1]
		*last = strings.TrimRight(*last, "\n") + "\n  The findings below are about the application without this defence."
	}
	return append(problems, found...)
}
