package attack

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
)

// updateVar is the environment variable that lets a run write one of the two files of a Spec.
const updateVar = "GOHARDENX_UPDATE"

const (
	snapshotKind = "snapshot"
	baselineKind = "baseline"

	fileSchema = 1 // of both
	mostBytes  = 16 << 20
)

// files applies Spec.Baseline and compares the run with Spec.Snapshot, or writes one of the
// two. Whatever it has to say is a finding, so a run that wrote something is never green.
func (r *report) files(spec Spec, test string) {
	if spec.Baseline == "" && spec.Snapshot == "" {
		return
	}
	mode := os.Getenv(updateVar)
	switch {
	case mode != "" && mode != snapshotKind && mode != baselineKind:
		r.aboutFile(updateVar+" has an unknown value", "it can be "+snapshotKind+" or "+baselineKind, nil)
		return
	case mode != "" && inCI():
		r.aboutFile(updateVar+" is set in CI", "the files are only written on the computer of somebody who reads the difference; "+
			"remove it there. The variable CI says that this is CI", nil)
		return
	}
	for _, f := range []struct{ field, name string }{{"Snapshot", spec.Snapshot}, {"Baseline", spec.Baseline}} {
		if f.name != "" && (!filepath.IsLocal(f.name) || filepath.Ext(f.name) != ".json") {
			r.aboutFile("Spec."+f.field+" is not usable",
				"it must be the name of a .json file in the folder of this test or below it, such as testdata/"+strings.ToLower(f.field)+".json", nil)
			return
		}
	}
	if filepath.Clean(spec.Snapshot) == filepath.Clean(spec.Baseline) {
		r.aboutFile("Spec.Snapshot and Spec.Baseline are the same file", "each needs one of its own", nil)
		return
	}
	if spec.Baseline != "" {
		r.useBaseline(spec.Baseline, mode == baselineKind, test)
	}
	if spec.Snapshot != "" {
		r.useSnapshot(spec, mode == snapshotKind, test)
	}
}

func (r *report) aboutFile(title, reason string, list []string) {
	r.add(finding{verdict: inconclusive, coverage: true, title: title, evidence: reason, list: list}, "", "", 0)
}

func inCI() bool {
	return !slices.Contains([]string{"", "0", "false", "no"}, strings.ToLower(os.Getenv("CI")))
}

// updateCommand is a line to copy. It runs only this test, in a shell such as bash or fish.
func updateCommand(kind, test string) string {
	info, _ := debug.ReadBuildInfo()
	return updateVar + "=" + kind + " " + testCommand(info, test) + " ."
}

// testCommand runs only this test, with the build tags of this test binary. The package is missing.
func testCommand(info *debug.BuildInfo, test string) string {
	parts := strings.Split(test, "/")
	for i, p := range parts {
		parts[i] = "^" + regexp.QuoteMeta(p) + "$"
	}
	tags := ""
	if info != nil {
		for _, s := range info.Settings {
			if s.Key == "-tags" && s.Value != "" {
				tags = " -tags " + inShell(s.Value)
			}
		}
	}
	return "go test" + tags + " -run " + inShell(strings.Join(parts, "/"))
}

func inShell(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// readFile reads one of the files. Its errors never hold text of the file.
func readFile(name string, into any) error {
	f, err := os.Open(name) // #nosec G304 -- a local name from the Spec
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, mostBytes+1))
	if err != nil {
		return err
	}
	if len(b) > mostBytes {
		return errors.New("it is larger than 16 MiB")
	}
	return parseFile(b, into)
}

func parseFile(b []byte, into any) error {
	var head struct{ Schema int }
	if err := json.Unmarshal(b, &head); err != nil {
		var at *json.SyntaxError
		if errors.As(err, &at) {
			return fmt.Errorf("line %d is not valid JSON; if a merge left marks there, take one side and update the file again",
				1+bytes.Count(b[:min(int(at.Offset), len(b))], []byte("\n")))
		}
		return errors.New("it is not a file of gohardenx")
	}
	if head.Schema != fileSchema {
		return fmt.Errorf("it has schema %d, and this version of gohardenx knows %d; use the version that wrote it, or delete the file and create it again",
			head.Schema, fileSchema)
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(into) != nil {
		return errors.New("a field is unknown or has the wrong type")
	}
	return nil
}

// written remembers what this test binary wrote, because two specs cannot share a file.
var written = struct {
	sync.Mutex
	files map[string]string
}{files: map[string]string{}}

// store writes the file if it has another text, and says so in the report.
func (r *report) store(kind, name, text string) {
	if old, err := os.ReadFile(name); err == nil && string(old) == text { // #nosec G304
		return
	}
	if err := replaceFile(name, text, (*os.File).WriteString); err != nil {
		r.aboutFile("the "+kind+" could not be written", err.Error(), nil)
		return
	}
	r.aboutFile("the "+kind+" was written", "read the difference in "+name+", commit it, and run the test again without "+updateVar, nil)
}

// replaceFile leaves the old file as it is until the new one is complete.
func replaceFile(name, text string, write func(*os.File, string) (int, error)) error {
	written.Lock()
	defer written.Unlock()
	full, err := filepath.Abs(name)
	if err != nil {
		return err
	}
	if old, ok := written.files[full]; ok && old != text {
		return errors.New("another test wrote something else into the same file; each Spec needs a file of its own")
	}
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil { // #nosec G301 -- like other folders of source code
		return err
	}
	if err := placeFile(name, text, write); err != nil {
		return err
	}
	written.files[full] = text
	return nil
}

// placeFile writes a whole file into a folder that exists, or leaves what is there.
func placeFile(name, text string, write func(*os.File, string) (int, error)) error {
	f, err := os.CreateTemp(filepath.Dir(name), ".gohardenx-*")
	if err != nil {
		return err
	}
	_, err = write(f, text)
	if err = errors.Join(err, f.Chmod(0o644), f.Close()); err == nil { // #nosec G302
		err = rename(f.Name(), name)
	}
	if err != nil {
		return errors.Join(err, os.Remove(f.Name()))
	}
	return nil
}

// rename tries again for a second on Windows, which refuses it as long as another program, such
// as a virus scanner, has one of the files open.
func rename(from, to string) error {
	err := os.Rename(from, to)
	for i := 0; i < 20 && err != nil && runtime.GOOS == "windows"; i++ {
		time.Sleep(50 * time.Millisecond)
		err = os.Rename(from, to)
	}
	return err
}

// fromFile makes text of a file harmless in a report: one line, without control characters.
func fromFile(s string) string {
	q := strconv.Quote(s)
	q = strings.ReplaceAll(q[1:len(q)-1], `\"`, `"`)
	if r := []rune(q); len(r) > 200 {
		q = string(r[:200]) + "…"
	}
	return q
}

// The files are written by hand, so that each thing that can change has a line of its own.

// inJSON is the value on one line. Characters that cannot be seen are written as numbers.
func inJSON(v any) string {
	var b, out strings.Builder
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	_ = e.Encode(v) // strings and lists of them
	for _, c := range strings.TrimSuffix(b.String(), "\n") {
		if strconv.IsPrint(c) {
			out.WriteRune(c)
			continue
		}
		for _, u := range utf16.Encode([]rune{c}) {
			fmt.Fprintf(&out, `\u%04x`, u)
		}
	}
	return out.String()
}

// field is one field of an object on one line, or nothing if it is empty.
func field(name string, value any) string {
	switch v := value.(type) {
	case string:
		if v != "" {
			return inJSON(name) + ": " + inJSON(v)
		}
	case []string:
		if len(v) > 0 {
			all := make([]string, len(v))
			for i, s := range v {
				all[i] = inJSON(s)
			}
			return inJSON(name) + ": [" + strings.Join(all, ", ") + "]"
		}
	}
	return ""
}

func object(fields ...string) string {
	return "{" + strings.Join(slices.DeleteFunc(fields, func(s string) bool { return s == "" }), ", ") + "}"
}

// lines is a list with one element on each line.
func lines(indent string, elements []string) string {
	if len(elements) == 0 {
		return "[]"
	}
	return "[\n" + indent + "  " + strings.Join(elements, ",\n"+indent+"  ") + "\n" + indent + "]"
}

func without[T comparable](a, b []T) []T {
	return slices.DeleteFunc(slices.Clone(a), func(x T) bool { return slices.Contains(b, x) })
}
