package attack

import (
	"fmt"
	"html"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/route"
)

// A team application: notes belong to a team, keys to a person, and a key is also below its team.
type teamUser struct {
	teams []string
	role  string
}
type teamThing struct{ team, person, project, text, code string }
type teamApp struct {
	route.Mux
	bug    string
	users  map[string]teamUser
	things map[string]map[int]teamThing // by kind
	n      int
}

func (a *teamApp) in(h func(http.ResponseWriter, *http.Request, string, teamUser)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, ok := a.users[who(r)]
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		h(w, r, who(r), u)
	}
}

func say(w http.ResponseWriter, s string) { _, _ = fmt.Fprint(w, html.EscapeString(s)) }

func newTeamApp(bug string) *teamApp {
	a := &teamApp{bug: bug, things: map[string]map[int]teamThing{"note": {}, "key": {}, "file": {}}, users: map[string]teamUser{
		"anna": {[]string{"red"}, "editor"}, "rita": {[]string{"red"}, "reader"}, "ben": {[]string{"blue"}, "editor"}, "bea": {[]string{"blue"}, "reader"}, "tom": {[]string{"red", "blue"}, "editor"}, "root": {nil, "admin"}}}
	a.HandleFunc("GET /me", a.in(func(w http.ResponseWriter, _ *http.Request, me string, _ teamUser) { say(w, "I am "+me+"!") }))
	get := func(w http.ResponseWriter, r *http.Request, kind string, ok func(teamThing) bool) (int, bool) {
		id, _ := strconv.Atoi(r.PathValue("id"))
		t, there := a.things[kind][id]
		if !there || !ok(t) {
			http.NotFound(w, r)
			return 0, false
		}
		return id, true
	}
	team := func(u teamUser) func(teamThing) bool {
		return func(t teamThing) bool {
			if bug == "first team" {
				return len(u.teams) > 0 && t.team == u.teams[0]
			}
			return slices.Contains(u.teams, t.team)
		}
	}
	// Somebody in two teams gets at what belongs to one user of the second one.
	second := func(u teamUser, t teamThing) func(string) bool {
		return func(name string) bool { return bug == name && len(u.teams) > 1 && t.team == u.teams[1] }
	}
	a.HandleFunc("GET /notes", a.in(func(w http.ResponseWriter, _ *http.Request, _ string, u teamUser) {
		for _, t := range a.things["note"] {
			if team(u)(t) || bug == "list notes" {
				say(w, t.text+" ")
			}
		}
	}))
	a.HandleFunc("GET /keys", a.in(func(w http.ResponseWriter, _ *http.Request, me string, u teamUser) {
		for _, t := range a.things["key"] {
			if t.person == me || bug == "list mates" && team(u)(t) || second(u, t)("second team in the list") {
				say(w, t.text+" ")
			}
		}
	}))
	a.HandleFunc("GET /notes/{id}", a.in(func(w http.ResponseWriter, r *http.Request, _ string, u teamUser) {
		if id, ok := get(w, r, "note", func(t teamThing) bool { return team(u)(t) || bug == "foreign team" }); ok {
			say(w, a.things["note"][id].text)
		}
	}))
	a.HandleFunc("POST /notes/{id}", a.in(func(w http.ResponseWriter, r *http.Request, _ string, u teamUser) {
		if id, ok := get(w, r, "note", team(u)); ok {
			if u.role != "editor" && bug != "reader writes" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			t := a.things["note"][id]
			t.text = r.PostFormValue("text")
			a.things["note"][id] = t
			say(w, "saved")
		}
	}))
	a.HandleFunc("GET /keys/{id}", a.in(func(w http.ResponseWriter, r *http.Request, me string, u teamUser) {
		if id, ok := get(w, r, "key", func(t teamThing) bool {
			return t.person == me || bug == "team sees key" && team(u)(t) || bug == "foreign key, no mate" && !team(u)(t) || second(u, t)("second team sees key")
		}); ok {
			say(w, a.things["key"][id].text)
		}
	}))
	// The team in the address is checked, and the key below it may not be.
	a.HandleFunc("GET /teams/{team}/keys/{id}", a.in(func(w http.ResponseWriter, r *http.Request, me string, u teamUser) {
		if !slices.Contains(u.teams, r.PathValue("team")) {
			http.NotFound(w, r)
			return
		}
		if id, ok := get(w, r, "key", func(t teamThing) bool {
			switch bug {
			case "mixed, mate":
				return t.team == r.PathValue("team")
			case "mixed, outsider":
				return t.person == me || !slices.Contains(u.teams, t.team)
			case "second team, mixed": // the key of a team below the address of another one
				return t.person == me && t.team == r.PathValue("team") || t.team != r.PathValue("team") && second(u, t)(bug)
			}
			return t.person == me && t.team == r.PathValue("team")
		}); ok {
			say(w, a.things["key"][id].text)
		}
	}))
	// Three values: an own project next to the file of a mate.
	a.HandleFunc("GET /teams/{team}/projects/{project}/files/{id}", a.in(func(w http.ResponseWriter, r *http.Request, me string, u teamUser) {
		if !slices.Contains(u.teams, r.PathValue("team")) || !strings.HasPrefix(r.PathValue("project"), me+"-") {
			http.NotFound(w, r)
			return
		}
		if id, ok := get(w, r, "file", func(t teamThing) bool {
			return t.project == r.PathValue("project") && t.team == r.PathValue("team") || bug == "three, mate" && t.team == r.PathValue("team")
		}); ok {
			say(w, a.things["file"][id].text)
		}
	}))
	a.HandleFunc("GET /admin", a.in(func(w http.ResponseWriter, _ *http.Request, _ string, u teamUser) {
		if u.role != "admin" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		say(w, "All users")
	}))
	return a
}

func (a *teamApp) spec(names ...string) Spec {
	s := (&tiny{}).spec()
	s.Target, s.Routes, s.Actors = Handler(a), a.Routes(), nil
	for _, n := range names {
		u := a.users[n]
		s.Actors = append(s.Actors, Actor{Name: n, Role: u.role, Groups: u.teams, Sees: "I am " + n + "!", Login: func() (Auth, error) {
			return func(r *http.Request) error { r.Header.Set("X-User", n); return nil }, nil
		}})
	}
	add := func(kind string, t teamThing) int { a.n++; a.things[kind][a.n] = t; return a.n }
	teamOf := func(owner string) string {
		if u, ok := a.users[owner]; ok && len(u.teams) > 0 {
			return u.teams[0]
		}
		return "none"
	}
	s.Objects = map[string]Object{
		"note": {Owners: []string{"red", "blue"}, Read: "GET /notes/{id}", Missing: Params{"id": "999999"}, New: func(owner, m string) (Params, error) {
			return Params{"id": strconv.Itoa(add("note", teamThing{team: owner, text: m}))}, nil
		}},
		"key": {Read: "GET /keys/{id}", Missing: Params{"id": "999999"}, New: func(owner, m string) (Params, error) {
			return Params{"team": teamOf(owner), "id": strconv.Itoa(add("key", teamThing{team: teamOf(owner), person: owner, text: m}))}, nil
		}},
		"file": {Read: "GET /teams/{team}/projects/{project}/files/{id}", Missing: Params{"id": "999999"}, New: func(owner, m string) (Params, error) {
			a.n++
			p := owner + "-" + strconv.Itoa(a.n)
			return Params{"team": teamOf(owner), "project": p, "id": strconv.Itoa(add("file", teamThing{team: teamOf(owner), project: p, person: owner, text: m}))}, nil
		}},
	}
	for _, kind := range []string{"key", "file"} {
		o := s.Objects[kind]
		for _, n := range names {
			if len(a.users[n].teams) > 0 {
				o.Owners = append(o.Owners, n)
			}
		}
		s.Objects[kind] = o
	}
	s.Rules = access.Rules{"GET /me": access.SignedIn, "GET /notes": access.SignedIn, "GET /keys": access.SignedIn, "GET /notes/{id}": access.Owner("note"),
		"POST /notes/{id}": access.Owner("note").WithRole("editor"), "GET /keys/{id}": access.Owner("key"), "GET /teams/{team}/keys/{id}": access.Owner("key"),
		"GET /teams/{team}/projects/{project}/files/{id}": access.Owner("file"), "GET /admin": access.Roles("admin")}
	s.Requests = map[string]Request{"GET /admin": {Shows: "All users"}, "GET /me": {Shows: "I am"}, "POST /notes/{id}": {Body: Form(url.Values{"text": {Marker}})}}
	return s
}

// Each fault is found once, and nothing else is.
func TestGroups(t *testing.T) {
	const note, key, teamKey, file = "GET /notes/{id}", "GET /keys/{id}", "GET /teams/{team}/keys/{id}", "GET /teams/{team}/projects/{project}/files/{id}"
	for bug, want := range map[string]string{
		"":                     "",
		"list notes":           leakingList + " GET /notes",
		"list mates":           leakingList + " GET /keys",
		"foreign team":         foreignObject + " " + note,
		"reader writes":        ownerRole + " POST /notes/{id}",
		"team sees key":        foreignObject + " " + key,
		"foreign key, no mate": foreignObject + " " + key,
		"mixed, mate":          foreignObject + " " + teamKey,
		"mixed, outsider":      mixedIDs + " " + teamKey,
		"three, mate":          mixedIDs + " " + file,
	} {
		r := check(newTeamApp(bug).spec("anna", "rita", "ben", "bea", "root"))
		if want == "" && !r.green() || want != "" && (len(r.findings) != 1 || r.findings[0].id+" "+r.findings[0].route != want) {
			t.Errorf("%q: want only %q, got:\n%s", bug, want, r)
			continue
		}
		// Each of them tries mixed IDs with both kinds of other users.
		if strings.HasPrefix(want, mixedIDs) && len(r.findings[0].actors) != 4 {
			t.Errorf("%q: want it for four actors, got %v", bug, r.findings[0].actors)
		}
	}
}

// What belongs to one user needs somebody else in the group. Without that, nothing shows whether the group gets at it.
func TestGroupOfOne(t *testing.T) {
	const title = "only one user of the group red can own an object of the kind key"
	for _, bug := range []string{"", "team sees key"} {
		s := newTeamApp(bug).spec("anna", "ben", "root")
		r := check(s)
		if r.count(broken) != 0 || r.count(inconclusive) != 4 || strings.Count(r.String(), title) != 1 || !strings.Contains(r.String(), "the group blue can own an object of the kind file") {
			t.Errorf("%q: want one INCONCLUSIVE for each kind and group, got:\n%s", bug, r)
		}
		s.skip(GroupMembers, "a team has one user")
		if r = check(s); !r.green() || !strings.Contains(r.String(), "GroupMembers, key of the group red: a team has one user") {
			t.Errorf("%q, skipped: want green and a line, got:\n%s", bug, r)
		}
	}
	// A group that owns everything itself needs no second user.
	s := newTeamApp("").spec("anna", "ben", "root")
	delete(s.Objects, "key")
	delete(s.Objects, "file")
	for _, p := range []string{"GET /keys", "GET /keys/{id}", "GET /teams/{team}/keys/{id}", "GET /teams/{team}/projects/{project}/files/{id}"} {
		delete(s.Rules, p)
		s.Routes = slices.DeleteFunc(slices.Clone(s.Routes), func(x string) bool { return x == p })
	}
	if r := check(s); !r.green() {
		t.Errorf("only groups own something: want green, got:\n%s", r)
	}
}

// Somebody is in two groups, and there is a third one.
func TestSeveralGroups(t *testing.T) {
	for bug, want := range map[string]verdict{"": "", "first team": inconclusive, "foreign team": broken, "team sees key": broken} {
		a := newTeamApp(bug)
		a.users["zoe"], a.users["zack"] = teamUser{[]string{"green"}, "editor"}, teamUser{[]string{"green"}, "editor"}
		s := a.spec("tom", "anna", "ben", "zoe", "zack", "root")
		o := s.Objects["note"]
		o.Owners = []string{"red", "blue", "green"}
		s.Objects["note"] = o
		if r := check(s); want == "" && !r.green() || want != "" && r.count(want) == 0 {
			t.Errorf("%q: want %q, got:\n%s", bug, want, r)
		}
	}
	// What is open only to somebody in two teams, and only for the second one, in any order of the actors.
	for bug, want := range map[string]string{"second team sees key": foreignObject + " GET /keys/{id}", "second team in the list": leakingList + " GET /keys", "second team, mixed": mixedIDs + " GET /teams/{team}/keys/{id}"} {
		for _, names := range [][]string{{"anna", "rita", "ben", "bea", "root", "tom", "zoe", "zack"}, {"tom", "ben", "bea", "anna", "rita", "root", "zoe", "zack"}} {
			a := newTeamApp(bug)
			a.users["zoe"], a.users["zack"] = teamUser{[]string{"green"}, "editor"}, teamUser{[]string{"green"}, "editor"}
			s := a.spec(names...)
			o := s.Objects["note"]
			o.Owners = []string{"red", "blue", "green"}
			s.Objects["note"] = o
			if r := check(s); len(r.findings) != 1 || r.findings[0].id+" "+r.findings[0].route != want || !slices.Equal(r.findings[0].actors, []string{"tom"}) {
				t.Errorf("%q, %v: want only %q for tom, got:\n%s", bug, names, want, r)
			}
		}
	}
	// Who is in every group meets no foreign object.
	a := newTeamApp("")
	if r := check(a.spec("tom", "anna", "ben", "root")); r.count(broken) > 0 || !strings.Contains(r.String(), "there is no second owner") {
		t.Errorf("in every group: want INCONCLUSIVE, got:\n%s", r)
	}
}

// The group is an object of its own, and its name stands in the address before the key.
func TestGroupAsObject(t *testing.T) {
	for bug, want := range map[string]string{"": "", "mixed, mate": foreignObject, "mixed, outsider": mixedIDs} {
		s := newTeamApp(bug).spec("anna", "rita", "ben", "bea", "root")
		s.Objects["team"] = Object{Owners: []string{"red", "blue"}, New: func(owner, _ string) (Params, error) { return Params{"name": owner}, nil }}
		key := s.Objects["key"]
		old := key.New
		key.New = func(owner, m string) (Params, error) {
			p, err := old(owner, m)
			delete(p, "team")
			return p, err
		}
		s.Objects["key"] = key
		s.Rules["GET /teams/{team}/keys/{id}"] = access.Owner("key").Param("team", "team", "name")
		r := check(s)
		if r.count(inconclusive) > 0 || want == "" && !r.green() || want != "" && !strings.Contains(r.String(), "BROKEN  "+want) {
			t.Errorf("%q: want %q, got:\n%s", bug, want, r)
		}
	}
}

func TestGroupsSpec(t *testing.T) {
	// The test does not say that the group owns the notes. The report says what may be wrong.
	a := newTeamApp("")
	s := a.spec("anna", "rita", "ben", "bea", "root")
	o := s.Objects["note"]
	o.Owners = []string{"anna", "rita", "ben", "bea"}
	old := o.New
	o.New = func(owner, m string) (Params, error) { return old(a.users[owner].teams[0], m) }
	s.Objects["note"] = o
	if r := check(s); !strings.Contains(r.String(), "note:     both users are in the same group. If the group owns the note, name the group in Owners") {
		t.Errorf("the group is not in Owners: want a note, got:\n%s", r)
	}
	if r := check(newTeamApp("team sees key").spec("anna", "rita", "ben", "bea", "root")); !strings.Contains(r.String(), ", who is in the same group") {
		t.Errorf("want the relation in the report, got:\n%s", r)
	}
	for _, name := range []string{"ben", "", Anonymous, InvalidSession} {
		s := newTeamApp("").spec("anna", "rita", "ben", "bea", "root")
		s.Actors[0].Groups = []string{name}
		if r := check(s); !strings.Contains(r.String(), "actor anna has a bad group") {
			t.Errorf("group %q: got:\n%s", name, r)
		}
	}
}

// The snapshot says whose object it was, also if User is not the name of an actor.
func TestSnapshotOwner(t *testing.T) {
	s := docsSpec(newTiny().withDocs(true))
	for i := range s.Actors {
		if a := &s.Actors[i]; a.Name == "anna" || a.Name == "ben" {
			a.User = a.Name
			a.Name += " in the browser"
		}
	}
	for _, u := range check(s).access["GET /spaces/{space}/docs/{n}"] {
		if want := u.Result == getsIn; want != (u.Object == "own") {
			t.Errorf("%+v", u)
		}
	}
	seen := map[string]bool{}
	r := check(newTeamApp("").spec("anna", "rita", "ben", "bea", "root"))
	for _, u := range append(r.access["GET /notes/{id}"], r.access["GET /keys/{id}"]...) {
		seen[u.Object+", "+u.Result] = true
	}
	want := map[string]bool{"of a group of the actor, allowed": true, "of another user in the same group, refused": true, "of another user, refused": true, "of another group, refused": true, "own, allowed": true}
	if !maps.Equal(seen, want) {
		t.Errorf("got %v", sortedKeys(seen))
	}
}
