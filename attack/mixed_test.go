package attack

import (
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
)

// tracker has issues in projects. With perProject, their numbers begin anew in
// each project, as on many sites; otherwise they are unique.
type tracker struct {
	*tiny
	hole       string // "", "child" (belongs to the project?), "parent" (is it mine?)
	perProject bool
	projects   map[int]*project
	next       int
	fillers    func(created int) int // other issues before the one with the marker
	withoutID  bool                  // answers show only the length
	others     int                   // writes to issues without the marker
}

type project struct {
	owner  string
	issues map[int]string
}

const (
	getIssue = "GET /projects/{p}/issues/{n}"
	putIssue = "PUT /projects/{p}/issues/{n}"
	delIssue = "DELETE /projects/{p}/issues/{n}"
)

func newTracker(hole string, perProject bool) *tracker {
	a := &tracker{tiny: newTiny(), hole: hole, perProject: perProject, projects: map[int]*project{}, fillers: func(n int) int { return n % 3 }}
	for _, pattern := range []string{getIssue, putIssue, delIssue} {
		a.HandleFunc(pattern, a.in(a.serve))
	}
	return a
}

func (a *tracker) serve(w http.ResponseWriter, r *http.Request) {
	p, _ := strconv.Atoi(r.PathValue("p"))
	n, _ := strconv.Atoi(r.PathValue("n"))
	pr := a.projects[p]
	if pr == nil || pr.owner != who(r) && a.hole != "parent" {
		http.NotFound(w, r)
		return
	}
	in := pr
	if _, ok := pr.issues[n]; !ok && a.hole == "child" {
		for _, other := range a.projects { // WHERE n = ? without the project
			if _, ok := other.issues[n]; ok {
				in = other
			}
		}
	}
	if a.hole == "parent" { // checks who owns the issue, then works on the project
		mine := false
		for _, other := range a.projects {
			if _, ok := other.issues[n]; ok && other.owner == who(r) {
				mine = true
			}
		}
		if !mine {
			http.NotFound(w, r)
			return
		}
		if _, ok := pr.issues[n]; !ok {
			n = slices.Max(slices.Collect(maps.Keys(pr.issues))) // the one with the marker
		}
	}
	text, ok := in.issues[n]
	if !ok {
		http.NotFound(w, r)
		return
	}
	if r.Method != "GET" && text == "another issue" {
		a.others++
	}
	switch r.Method {
	case "PUT":
		b, _ := io.ReadAll(r.Body)
		in.issues[n] = string(b)
	case "DELETE":
		delete(in.issues, n)
	}
	if a.withoutID {
		text = fmt.Sprintf("size: %d", len(text))
	}
	if r.Method == "GET" {
		_, _ = io.WriteString(w, text)
	}
}

func (a *tracker) spec() Spec {
	s := a.tiny.spec()
	s.Actors = s.Actors[:2]
	created := 0
	s.Objects = map[string]Object{"issue": {
		Missing: Params{"p": "999999", "n": "999999"}, Read: getIssue,
		New: func(owner, marker string) (Params, error) {
			created++
			id := len(a.projects) + 1000
			pr := &project{owner: owner, issues: map[int]string{}}
			a.projects[id] = pr
			n := 0
			for i := range a.fillers(created) + 1 {
				if n = i + 1; !a.perProject {
					a.next++
					n = a.next
				}
				pr.issues[n] = "another issue"
			}
			pr.issues[n] = marker
			return Params{"p": strconv.Itoa(id), "n": strconv.Itoa(n)}, nil
		},
	}}
	s.Rules = access.Rules{"GET /me": access.SignedIn}
	for _, pattern := range []string{getIssue, putIssue, delIssue} {
		s.Rules[pattern] = access.Owner("issue")
	}
	s.Requests[putIssue] = Request{Body: Body{ContentType: "text/plain", Data: Marker}}
	return s
}

func TestMixedIDs(t *testing.T) {
	wantGreen(t, newTracker("", false).spec())
	for hole, values := range map[string]string{"child": "an own {p} and a foreign {n}", "parent": "an own {n} and a foreign {p}"} {
		r := check(newTracker(hole, false).spec())
		if len(r.brokenBy()) != 3 || r.count(broken) != 3 || r.count(inconclusive) != 0 {
			t.Errorf("%s: want three routes broken, got:\n%s", hole, r)
		}
		for _, want := range []string{"an ID of another user is accepted next to an own one [CWE-639]", "after a request with " + values, " as anna, with " + values, "actors:   anna, ben\n"} {
			if strings.Count(r.String(), want) != 3 {
				t.Errorf("%s: want %q three times, got:\n%s", hole, want, r)
			}
		}
	}
}

// The numbers begin anew in each project, so the pair may name another issue of
// the attacker, who may of course read, change and delete it.
func TestNumbersPerProject(t *testing.T) {
	a := newTracker("", true)
	s := a.spec()
	r := check(s)
	if !r.green() || len(r.mixSame) > 0 {
		t.Errorf("want green, got:\n%s", r)
	}
	// The page is not empty, and gohardenx cannot know whose issue it shows.
	for _, line := range r.mixUnclear {
		if !strings.HasPrefix(line, getIssue) {
			t.Errorf("a write is listed, although the answer is empty and nothing changed: %s", line)
		}
	}
	if len(r.mixUnclear) == 0 {
		t.Error("the page is not listed")
	}
	if a.others == 0 {
		t.Error("no pair named another issue of the attacker, so the test shows nothing")
	}
}

// Every project has only the issue 1. No attack is counted that was none.
func TestEqualIDsAreNoCheck(t *testing.T) {
	run := func(fillers func(int) int) *report {
		a := newTracker("", true)
		a.fillers = fillers
		s := a.spec()
		s.Routes = []string{"GET /me", putIssue, delIssue} // what a page shows may be unclear
		delete(s.Rules, getIssue)
		r := check(s)
		if !r.green() {
			t.Errorf("want green, got:\n%s", r)
		}
		return r
	}
	equal, tried := run(func(int) int { return 0 }), run(func(n int) int { return n % 5 })
	if len(equal.mixSame) != 4 || !strings.Contains(equal.String(), "New returned the same value for both users:\n") ||
		!strings.Contains(equal.String(), "\n  PUT /projects/{p}/issues/{n}, an own {p} and a foreign {n}\n") {
		t.Errorf("the routes are not listed:\n%s", equal)
	}
	// Two objects in a row are alike. That is chance, and another one is made.
	if r := run(func(n int) int { return n / 2 % 3 }); len(r.mixSame) != 0 || r.held != tried.held {
		t.Errorf("held %d, listed %v", r.held, r.mixSame)
	}
	// Two routes, two actors, two directions.
	if len(tried.mixSame) != 0 || tried.held-equal.held != 8 {
		t.Errorf("held %d and %d, listed %v", equal.held, tried.held, tried.mixSame)
	}
}

// The answer never shows whose issue it is.
func TestMixedIDsUnclear(t *testing.T) {
	a := newTracker("", true)
	a.withoutID = true
	a.fillers = func(n int) int { return 3 + n%3 }
	s := a.spec()
	s.Routes = []string{"GET /me", getIssue}
	s.Rules = access.Rules{"GET /me": access.SignedIn, getIssue: access.Owner("issue")}
	s.Requests = map[string]Request{getIssue: {Shows: "size:"}}
	o := s.Objects["issue"]
	o.Read = ""
	s.Objects["issue"] = o
	r := check(s)
	if !r.green() || len(r.mixUnclear) == 0 || !strings.Contains(r.String(), "Nothing shows whose data it was") {
		t.Errorf("want green with a list, got:\n%s", r)
	}
}

// Three IDs in the path: each cut is tried in both directions.
func TestThreeIDs(t *testing.T) {
	const pattern = "GET /orgs/{org}/projects/{project}/issues/{issue}"
	type ids struct{ org, project, issue string }
	for _, hole := range []string{"", "org", "project", "issue"} {
		a := newTiny()
		issues := map[string]string{} // issue to text; the IDs of one object share their number
		var asked []ids
		a.HandleFunc(pattern, a.in(func(w http.ResponseWriter, r *http.Request) {
			v := ids{r.PathValue("org"), r.PathValue("project"), r.PathValue("issue")}
			asked = append(asked, v)
			for name, id := range map[string]string{"org": v.org, "project": v.project, "issue": v.issue} {
				if name != hole && !strings.HasPrefix(id, who(r)) {
					http.NotFound(w, r)
					return
				}
			}
			// The IDs that are checked are consistent; the hole decides what is shown.
			show := map[string]string{"": v.issue, "org": v.org, "project": v.project, "issue": v.issue}[hole]
			if text, ok := issues[show]; ok {
				_, _ = io.WriteString(w, text)
				return
			}
			http.NotFound(w, r)
		}))
		s := a.spec()
		s.Actors = s.Actors[:2]
		s.Rules[pattern] = access.Owner("issue")
		s.Objects = map[string]Object{"issue": {Missing: Params{"org": "x", "project": "x", "issue": "x"}, Read: pattern,
			New: func(owner, marker string) (Params, error) {
				a.n++
				id := fmt.Sprintf("%s-%d", owner, a.n)
				issues[id] = marker
				return Params{"org": id, "project": id, "issue": id}, nil
			}}}
		r := check(s)
		mixes := map[string]bool{}
		for _, v := range asked {
			mixes[v.org[:1]+v.project[:1]+v.issue[:1]] = true
		}
		for _, m := range []string{"abb", "aab", "baa", "bba"} {
			if !mixes[m] {
				t.Errorf("%s was not tried", m)
			}
		}
		if mixes["aba"] || mixes["bab"] {
			t.Error("more than each cut was tried")
		}
		switch hole {
		case "":
			if !r.green() {
				t.Errorf("want green, got:\n%s", r)
			}
		case "project": // the known limit: only the middle ID is not checked
			if !r.green() {
				t.Errorf("the limit in the documentation is gone, got:\n%s", r)
			}
		default:
			if len(r.brokenBy()) != 1 {
				t.Errorf("%s: want broken, got:\n%s", hole, r)
			}
		}
	}
}

// Two kinds of object, joined with Param: a document is put into a folder.
func TestMixedKinds(t *testing.T) {
	const move, readFolder = "PUT /docs/{doc}/folder/{to}", "GET /folders/{id}"
	for _, hole := range []string{"", "doc", "folder"} {
		a := newTiny()
		type thing struct{ owner, text string }
		docs, folders := map[string]*thing{}, map[string]*thing{}
		show := func(from map[string]*thing) http.HandlerFunc {
			return a.in(func(w http.ResponseWriter, r *http.Request) {
				if x := from[r.PathValue("id")]; x != nil && x.owner == who(r) {
					_, _ = io.WriteString(w, x.text)
					return
				}
				http.NotFound(w, r)
			})
		}
		a.HandleFunc(readFolder, show(folders))
		a.HandleFunc("GET /docs/{id}", show(docs))
		a.HandleFunc(move, a.in(func(w http.ResponseWriter, r *http.Request) {
			d, f := docs[r.PathValue("doc")], folders[r.PathValue("to")]
			if d == nil || f == nil || d.owner != who(r) && hole != "doc" || f.owner != who(r) && hole != "folder" {
				http.NotFound(w, r)
				return
			}
			d.text += " moved"
			f.text += " +1"
		}))
		s := a.spec()
		s.Actors = s.Actors[:2]
		create := func(in map[string]*thing, prefix string) func(string, string) (Params, error) {
			return func(owner, marker string) (Params, error) {
				a.n++
				id := prefix + strconv.Itoa(a.n)
				in[id] = &thing{owner, marker}
				return Params{"id": id}, nil
			}
		}
		s.Objects = map[string]Object{
			"doc":    {New: create(docs, "d"), Missing: Params{"id": "0"}, Read: "GET /docs/{id}"},
			"folder": {New: create(folders, "f"), Missing: Params{"id": "0"}, Read: readFolder},
		}
		s.Rules["GET /docs/{id}"], s.Rules[readFolder] = access.Owner("doc"), access.Owner("folder")
		s.Rules[move] = access.Owner("doc").Param("doc", "doc", "id").Param("to", "folder", "id")
		if hole == "" {
			if r := check(s); !r.green() || len(r.unchecked) > 0 {
				t.Errorf("want green without a list, got:\n%s", r)
			}
			o := s.Objects["folder"]
			o.Read = ""
			s.Objects["folder"] = o
			if r := check(s); !r.green() || len(r.unchecked) != 1 {
				t.Errorf("nobody looks at the folder, but the route is not listed:\n%s", r)
			}
			continue
		}
		wantOnly(t, s, broken, move+": an ID of another user is accepted next to an own one")
		if r := check(s).String(); !strings.Contains(r, "of a fresh "+hole+" of ben") {
			t.Errorf("the wrong object is named:\n%s", r)
		}
	}
}

// The ID of the child is in the query, its version in a header.
func TestMixedIDsInQueryAndHeader(t *testing.T) {
	const get, del = "GET /projects/{p}", "DELETE /projects/{p}"
	for _, hole := range []string{"", "child"} {
		a := newTracker(hole, false)
		a.fillers = func(int) int { return 0 }
		for _, pattern := range []string{get, del} {
			a.HandleFunc(pattern, a.in(func(w http.ResponseWriter, r *http.Request) {
				n := r.URL.Query().Get("issue")
				if r.Method == "DELETE" && r.Header.Get("If-Match") != "v"+n {
					w.WriteHeader(http.StatusPreconditionFailed)
					return
				}
				r.SetPathValue("n", n)
				a.serve(w, r)
			}))
		}
		s := a.spec()
		o := s.Objects["issue"]
		create := o.New
		o.New = func(owner, marker string) (Params, error) {
			p, err := create(owner, marker)
			p["version"] = "v" + p["n"]
			return p, err
		}
		o.Missing["version"] = "v" + o.Missing["n"]
		s.Objects["issue"] = o
		s.Routes = []string{"GET /me", get, del}
		s.Rules = access.Rules{"GET /me": access.SignedIn, get: access.Owner("issue"), del: access.Owner("issue")}
		query := map[string]string{"issue": "{n}"}
		s.Requests = map[string]Request{get: {Query: query}, del: {Query: query, Header: map[string]string{"If-Match": "{version}"}}}
		r := check(s)
		if hole == "" && !r.green() {
			t.Errorf("want green, got:\n%s", r)
		}
		if hole != "" && len(r.brokenBy()) != 2 {
			t.Errorf("want both routes broken, got:\n%s", r)
		}
	}
}

// Fixed values in Request.Params are the same for everybody and not mixed.
func TestFixedValuesAreNotMixed(t *testing.T) {
	const pattern = "GET /projects/{p}/issues/{n}/{lang}"
	a := newTracker("", false)
	a.HandleFunc(pattern, a.in(a.serve))
	s := a.spec()
	s.Rules[pattern] = access.Owner("issue")
	s.Requests[pattern] = Request{Params: Params{"lang": "en"}}
	r := check(s)
	if !r.green() || strings.Contains(r.String(), "{lang}") || len(r.mixSame) > 0 {
		t.Errorf("got:\n%s", r)
	}
}

func TestMixedIDsEndInAnError(t *testing.T) {
	a := newTracker("", false)
	s := a.spec()
	inner := s.Target
	s.Target = Target{do: func(r *http.Request) exchange {
		parts := strings.Split(r.URL.Path, "/")
		if len(parts) == 5 {
			p, _ := strconv.Atoi(parts[2])
			n, _ := strconv.Atoi(parts[4])
			if pr := a.projects[p]; pr != nil && pr.issues[n] == "" && n != 999999 {
				return exchange{status: http.StatusInternalServerError}
			}
		}
		return inner.do(r)
	}}
	r := check(s)
	if r.count(broken) != 0 || !strings.Contains(r.String(), "the attack with an own and a foreign ID ended in an error") {
		t.Errorf("got:\n%s", r)
	}
}

// afterMixed calls f after each request that has an issue of another project.
func afterMixed(a *tracker, s *Spec, f func(n string)) {
	inner := s.Target
	s.Target = Target{do: func(r *http.Request) exchange {
		out := inner.do(r)
		if parts := strings.Split(r.URL.Path, "/"); len(parts) == 5 {
			p, _ := strconv.Atoi(parts[2])
			n, _ := strconv.Atoi(parts[4])
			if pr := a.projects[p]; pr != nil && pr.issues[n] == "" && r.Method == "GET" {
				f(parts[4])
			}
		}
		return out
	}}
}

func TestReadFailsAfterMixedIDs(t *testing.T) {
	a := newTracker("", false)
	s := a.spec()
	delete(s.Rules, putIssue)
	delete(s.Rules, delIssue)
	delete(s.Requests, putIssue)
	s.Routes = []string{"GET /me", getIssue}
	failing := ""
	afterMixed(a, &s, func(n string) { failing = n })
	inner := s.Target
	s.Target = Target{do: func(r *http.Request) exchange {
		if failing != "" && strings.HasSuffix(r.URL.Path, "/"+failing) {
			failing = ""
			return exchange{status: http.StatusInternalServerError}
		}
		return inner.do(r)
	}}
	wantOnly(t, s, inconclusive, "the object could not be read back")
}

// The page changes by itself, so the attack is repeated, and then the numbers
// are equal.
func TestEqualIDsWhenRepeated(t *testing.T) {
	a := newTracker("", true)
	s := a.spec()
	s.Rules = access.Rules{"GET /me": access.SignedIn, getIssue: access.Owner("issue")}
	s.Requests = nil
	s.Routes = []string{"GET /me", getIssue}
	mixed, looks := false, 0
	a.fillers = func(n int) int {
		if mixed {
			return 0
		}
		return n % 3
	}
	afterMixed(a, &s, func(string) { mixed = true })
	inner := s.Target
	s.Target = Target{do: func(r *http.Request) exchange {
		out := inner.do(r)
		if out.status == http.StatusOK && strings.Contains(r.URL.Path, "/issues/") {
			looks++
			out.body += fmt.Sprintf(" look %d", looks)
		}
		return out
	}}
	r := check(s)
	if r.count(broken) != 0 || !strings.Contains(r.String(), "the attack with an own and a foreign ID cannot be repeated") {
		t.Errorf("got:\n%s", r)
	}
}

// Own project, foreign issue: the answer hides the text, but not the address of
// the other user. The marker cannot show that, so the pair must be listed.
func TestMixedIDsShowOtherData(t *testing.T) {
	for _, pattern := range []string{getIssue, putIssue} {
		a := newTracker("", false)
		s := a.spec()
		inner := s.Target
		s.Target = Target{do: func(r *http.Request) exchange {
			out := inner.do(r)
			if parts := strings.Split(r.URL.Path, "/"); out.status == http.StatusNotFound && len(parts) == 5 && pattern == r.Method+" /projects/{p}/issues/{n}" {
				p, _ := strconv.Atoi(parts[2])
				n, _ := strconv.Atoi(parts[4])
				for _, other := range a.projects {
					if _, ok := other.issues[n]; ok && a.projects[p] != nil && a.projects[p].owner == who(r) {
						return exchange{status: http.StatusOK, body: "hidden, by " + other.owner + "@corp.test"}
					}
				}
			}
			return out
		}}
		r := check(s)
		if want := []string{pattern + ", an own {p} and a foreign {n}"}; !r.green() || !slices.Equal(r.mixUnclear, want) {
			t.Errorf("want green and %q, got:\n%s", want, r)
		}
	}
}

// No change can be seen on this route, so an empty answer tells nothing.
func TestMixedIDsEmptyAnswer(t *testing.T) {
	a := newTracker("", false)
	s := a.spec()
	s.Routes, s.Rules = []string{putIssue}, access.Rules{putIssue: access.Owner("issue")}
	s.Requests = map[string]Request{putIssue: {Shows: "saved"}}
	o := s.Objects["issue"]
	o.Read = ""
	s.Objects["issue"] = o
	inner := s.Target
	s.Target = Target{do: func(r *http.Request) exchange {
		p, _ := strconv.Atoi(strings.Split(r.URL.Path+"//", "/")[2])
		out := inner.do(r)
		switch {
		case r.Method != "PUT":
		case out.status == http.StatusOK:
			out.body = "saved"
		case a.projects[p] != nil && a.projects[p].owner == who(r) && !strings.HasSuffix(r.URL.Path, "/999999"):
			return exchange{status: http.StatusNoContent}
		}
		return out
	}}
	r := check(s)
	if want := []string{putIssue + ", an own {p} and a foreign {n}"}; !r.green() || !slices.Equal(r.mixUnclear, want) {
		t.Errorf("want green and %q, got:\n%s", want, r)
	}
}
