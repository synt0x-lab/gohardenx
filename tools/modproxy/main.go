// Command modproxy packs the modules that a release publishes as a module proxy on the disk,
// so they can be tried as a user gets them, before a tag exists.
//
//	go run ./modproxy -root .. -version v0.1.0 -out /tmp/proxy
//	GOPROXY=file:///tmp/proxy,https://proxy.golang.org GONOSUMDB=github.com/synt0x-lab/* go get …
//
// It fails if one of them has a replace directive: whoever downloads a module does not get
// what that names.
package main

import (
	"archive/zip"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

func main() {
	root := flag.String("root", ".", "directory of the repository")
	version := flag.String("version", "v0.0.0-try", "version of all modules")
	out := flag.String("out", "", "directory for the proxy")
	flag.Parse()
	if err := run(*root, *version, *out); err != nil {
		fmt.Fprintln(os.Stderr, "modproxy:", err)
		os.Exit(1)
	}
}

func run(root, version, out string) error {
	if out == "" {
		return errors.New("-out is missing")
	}
	// What Git has or would add, so ignored files stay out, as they do in a release.
	list, err := output(root, "git", "ls-files", "-z", "--cached", "--others", "--exclude-standard")
	if err != nil {
		return err
	}
	files := strings.Split(strings.TrimRight(string(list), "\x00"), "\x00")
	slices.Sort(files)
	files = slices.Compact(files)
	var modules []string // every directory with a go.mod
	for _, f := range files {
		if filepath.Base(f) == "go.mod" {
			modules = append(modules, filepath.ToSlash(filepath.Dir(f)))
		}
	}
	for _, dir := range modules {
		if dir != "." && !strings.HasPrefix(dir, "adapters/") {
			continue // samples and tools are not published
		}
		if err := pack(root, dir, version, out, files, modules); err != nil {
			return fmt.Errorf("%s: %w", dir, err)
		}
	}
	return nil
}

func pack(root, dir, version, out string, files, modules []string) error {
	text, err := output(filepath.Join(root, dir), "go", "mod", "edit", "-json")
	if err != nil {
		return err
	}
	var mod struct {
		Module  struct{ Path string }
		Replace []any
	}
	if err := json.Unmarshal(text, &mod); err != nil {
		return err
	}
	if len(mod.Replace) > 0 {
		return errors.New("a published module must not have a replace directive")
	}
	at := filepath.Join(out, filepath.FromSlash(mod.Module.Path), "@v")
	if err := os.MkdirAll(at, 0o750); err != nil {
		return err
	}
	info, err := json.Marshal(map[string]string{"Version": version, "Time": time.Now().UTC().Format(time.RFC3339)})
	if err != nil {
		return err
	}
	gomod, err := os.ReadFile(filepath.Join(root, dir, "go.mod")) // #nosec G304
	if err != nil {
		return err
	}
	for name, content := range map[string][]byte{"list": []byte(version + "\n"), version + ".info": info, version + ".mod": gomod} {
		if err := os.WriteFile(filepath.Join(at, name), content, 0o600); err != nil {
			return err
		}
	}
	f, err := os.Create(filepath.Join(at, version+".zip")) // #nosec G304
	if err != nil {
		return err
	}
	z := zip.NewWriter(f)
	n := 0
	licence := false
	for _, name := range files {
		if owner(name, modules) != dir {
			continue
		}
		inside := name
		if dir != "." {
			inside = strings.TrimPrefix(name, dir+"/")
		}
		licence = licence || inside == "LICENSE"
		if err := add(z, filepath.Join(root, name), mod.Module.Path+"@"+version+"/"+inside); err != nil {
			return err
		}
		n++
	}
	if !licence { // the go command takes that of the repository
		if err := add(z, filepath.Join(root, "LICENSE"), mod.Module.Path+"@"+version+"/LICENSE"); err != nil {
			return err
		}
	}
	if err := errors.Join(z.Close(), f.Close()); err != nil {
		return err
	}
	fmt.Printf("%s@%s: %d files\n", mod.Module.Path, version, n)
	return nil
}

// owner returns the module that a file belongs to: the one with the longest path above it.
func owner(name string, modules []string) string {
	best := ""
	for _, m := range modules {
		if (m == "." && best == "") || (strings.HasPrefix(name, m+"/") && (best == "." || len(m) > len(best))) {
			best = m
		}
	}
	return best
}

func add(z *zip.Writer, from, to string) error {
	info, err := os.Lstat(from)
	if errors.Is(err, os.ErrNotExist) {
		return nil // deleted, but Git still knows it
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", from)
	}
	r, err := os.Open(from) // #nosec G304
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	w, err := z.Create(to)
	if err != nil {
		return err
	}
	_, err = io.Copy(w, r)
	return err
}

func output(dir string, name string, args ...string) ([]byte, error) {
	c := exec.Command(name, args...) // #nosec G204
	c.Dir, c.Stderr = dir, os.Stderr
	return c.Output()
}
