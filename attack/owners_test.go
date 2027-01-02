package attack

import (
	"crypto/rand"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/route"
)

// mixedApp has notes that belong to a user or to a team, in one list, and boards that belong to a team only.
// A bug opens what belongs to one of the two, and never the other.
type mixedApp struct {
	route.Mux
	bug    string
	teams  map[string][]string
	admin  map[string]bool
	things map[string]map[int]*teamThing // the owner is in person
	n      int
	over   map[string]bool // logins that ended
	logins int

	cookies map[string]string // logins in a cookie, and whose they are
	tokens  map[string]string // names that are a token, and whose they are
}

// login is what a request sends: the name, and the number of the login.
func (a *mixedApp) login(r *http.Request) (name string, live bool) {
	if c, err := r.Cookie("session"); err == nil {
		return a.cookies[c.Value], a.cookies[c.Value] != ""
	}
	name, _, _ = strings.Cut(who(r), "#")
	return name, name != "" && !a.over[who(r)]
}

func (a *mixedApp) team(owner string) bool {
	return owner == "red" || owner == "blue" || owner == "green"
}

// mates reports whether two users are in one team.
func (a *mixedApp) mates(x, y string) bool {
	return x != y && slices.ContainsFunc(a.teams[x], func(t string) bool { return slices.Contains(a.teams[y], t) })
}

// opens says whether the bug opens an object of this owner to somebody who may not have it.
func (a *mixedApp) opens(me, owner string) bool {
	switch a.bug {
	case "teams":
		return a.team(owner)
	case "users":
		return !a.team(owner) && !a.mates(me, owner)
	case "mates":
		return a.mates(me, owner)
	case "both":
		return true
	}
	return false
}

func newMixedApp(bug string) *mixedApp {
	a := &mixedApp{bug: bug, things: map[string]map[int]*teamThing{"note": {}, "board": {}}, over: map[string]bool{},
		teams: map[string][]string{"anna": {"red"}, "ben": {"red"}, "carol": {"blue"}, "dave": {"blue"}}, admin: map[string]bool{"root": true}}
	in := func(h func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			name, live := a.login(r)
			if !live {
				if id, err := strconv.Atoi(r.PathValue("id")); err == nil && a.things["note"][id] != nil {
					owner := a.things["note"][id].person
					switch {
					// The login is over, and the list of its teams is still in a cache.
					case a.bug == "teams after the end" && name != "" && slices.Contains(a.teams[name], owner):
						h(w, r, name)
						return
					case a.bug == "teams with any cookie" && a.team(owner) && r.Header.Get("Cookie") != "",
						a.bug == "teams without a login" && a.team(owner), a.bug == "users without a login" && !a.team(owner):
						say(w, a.things["note"][id].text)
						return
					}
				}
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			h(w, r, name)
		}
	}
	mine := func(me, owner string) bool {
		return owner == me || owner == a.tokens[me] || slices.Contains(a.teams[me], owner)
	}
	note := func(r *http.Request) *teamThing {
		id, _ := strconv.Atoi(r.PathValue("id"))
		return a.things["note"][id]
	}
	a.HandleFunc("GET /me", in(func(w http.ResponseWriter, _ *http.Request, me string) { say(w, "I am "+me+"!") }))
	a.HandleFunc("GET /notes", in(func(w http.ResponseWriter, _ *http.Request, me string) {
		for _, t := range a.things["note"] {
			if mine(me, t.person) || a.opens(me, t.person) {
				say(w, t.text+" ")
			}
		}
	}))
	a.HandleFunc("GET /notes/{id}", in(func(w http.ResponseWriter, r *http.Request, me string) {
		t := note(r)
		if t == nil || !mine(me, t.person) && !a.opens(me, t.person) {
			http.NotFound(w, r)
			return
		}
		say(w, t.text)
	}))
	a.HandleFunc("GET /notes/{id}/print", in(func(w http.ResponseWriter, r *http.Request, me string) {
		t := note(r)
		if t == nil || !mine(me, t.person) {
			http.NotFound(w, r)
			return
		}
		say(w, t.text)
		if a.bug == "a visit changes what a team has" && a.team(t.person) {
			t.text += " printed"
		}
	}))
	a.HandleFunc("POST /notes/{id}", in(func(w http.ResponseWriter, r *http.Request, me string) {
		t := note(r)
		if t == nil || !mine(me, t.person) && !a.opens(me, t.person) {
			http.NotFound(w, r)
			return
		}
		t.text = r.PostFormValue("text")
		say(w, "saved")
	}))
	a.HandleFunc("GET /audit/{id}", in(func(w http.ResponseWriter, r *http.Request, me string) {
		t := note(r)
		if !a.admin[me] && (t == nil || !a.opens(me, t.person)) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if t == nil {
			http.NotFound(w, r)
			return
		}
		say(w, t.text)
	}))
	// Whoever knows the code may read a note, also without a login.
	a.HandleFunc("GET /shared/{id}", func(w http.ResponseWriter, r *http.Request) {
		t := note(r)
		if t == nil || r.FormValue("code") != t.code && (a.bug != "teams need no code" || !a.team(t.person)) {
			http.NotFound(w, r)
			return
		}
		say(w, t.text)
	})
	// A note next to a board. The board must be one of an own team, and the note an own one.
	a.HandleFunc("GET /boards/{board}/notes/{id}", in(func(w http.ResponseWriter, r *http.Request, me string) {
		b, _ := strconv.Atoi(r.PathValue("board"))
		board, t := a.things["board"][b], note(r)
		if board == nil || t == nil || !mine(me, board.person) {
			http.NotFound(w, r)
			return
		}
		mates := a.bug == "mates at a board" && a.mates(me, t.person) && slices.Contains(a.teams[t.person], board.person)
		if !mine(me, t.person) && !a.opens(me, t.person) && !mates {
			http.NotFound(w, r)
			return
		}
		say(w, board.text+" "+t.text)
	}))
	return a
}

// spec is for some of the routes. owners can have a note.
func (a *mixedApp) spec(actors, owners []string, routes ...string) Spec {
	s := (&tiny{}).spec()
	s.Target, s.Actors = Handler(a), nil
	for _, n := range actors {
		role := "user"
		if a.admin[n] {
			role = "admin"
		}
		s.Actors = append(s.Actors, Actor{Name: n, Role: role, Groups: a.teams[n], Sees: "I am " + n + "!", Login: func() (Auth, error) {
			a.logins++
			value := n + "#" + strconv.Itoa(a.logins)
			return func(r *http.Request) error { r.Header.Set("X-User", value); return nil }, nil
		}})
	}
	create := func(kind, param string) func(string, string) (Params, error) {
		return func(owner, m string) (Params, error) {
			a.n++
			a.things[kind][a.n] = &teamThing{person: owner, text: m, code: rand.Text()}
			return Params{param: strconv.Itoa(a.n), "code": a.things[kind][a.n].code}, nil
		}
	}
	s.Objects = map[string]Object{"note": {Owners: owners, Read: "GET /notes/{id}", Missing: Params{"id": "999999"}, New: create("note", "id")}}
	all := access.Rules{"GET /me": access.SignedIn, "GET /notes": access.SignedIn, "GET /notes/{id}": access.Owner("note"), "POST /notes/{id}": access.Owner("note"), "GET /notes/{id}/print": access.Owner("note"), "GET /shared/{id}": access.Link("note", "code"),
		"GET /audit/{id}": access.Roles("admin").On("note"), "GET /boards/{board}/notes/{id}": access.Owner("note").Param("board", "board", "board")}
	s.Rules, s.Routes = access.Rules{}, nil
	for _, p := range append([]string{"GET /me", "GET /notes/{id}"}, routes...) {
		s.Rules[p], s.Routes = all[p], append(s.Routes, p)
		if strings.Contains(p, "{board}") {
			s.Objects["board"] = Object{Owners: []string{"blue", "red"}, Missing: Params{"board": "999999"}, New: create("board", "board")}
		}
	}
	slices.Sort(s.Routes)
	s.Routes = slices.Compact(s.Routes)
	s.Requests = map[string]Request{"GET /me": {Shows: "I am"}, "POST /notes/{id}": {Body: Form(url.Values{"text": {Marker}})}}
	if slices.Contains(routes, "GET /shared/{id}") {
		s.Requests["GET /shared/{id}"] = Request{Query: map[string]string{"code": "{code}"}}
	}
	if !slices.Contains(routes, "POST /notes/{id}") {
		delete(s.Requests, "POST /notes/{id}")
	}
	return s
}

// whoGotIn lists the findings with who got in, in the order of the actors.
func whoGotIn(r *report) []string {
	var out []string
	for _, f := range r.findings {
		out = append(out, string(f.verdict)+" "+f.id+" "+f.route+" "+strings.Join(f.actors, ","))
	}
	slices.Sort(out)
	return out
}

func wantFound(t *testing.T, name string, r *report, want ...string) {
	t.Helper()
	if got := whoGotIn(r); !slices.Equal(got, want) {
		t.Errorf("%s: want %q, got %q:\n%s", name, want, got, r)
	}
}

var (
	teamActors = []string{"anna", "ben", "carol", "dave", "root"}
	noteUsers  = []string{"anna", "ben", "carol", "dave", "root"}
	noteTeams  = []string{"red", "blue"}
)

// A kind that users and groups can own: both are attacked, in any order of Owners, by teamActors, also by
// somebody in no group. A hole is one finding on each route.
func TestOwnersOfBothKinds(t *testing.T) {
	const read, write, list, audit = "GET /notes/{id}", "POST /notes/{id}", "GET /notes", "GET /audit/{id}"
	// The result must not depend on who stands first.
	for name, owners := range map[string][]string{
		"users first": slices.Concat(noteUsers, noteTeams),
		"teams first": slices.Concat(noteTeams, noteUsers),
		"in turn":     {"anna", "red", "carol", "blue", "ben", "root", "dave"},
	} {
		for bug, who := range map[string]string{"": "", "teams": "anna,ben,carol,dave,root", "users": "anna,ben,carol,dave,root", "mates": "anna,ben,carol,dave", "both": "anna,ben,carol,dave,root"} {
			var want []string
			if who != "" {
				want = []string{"BROKEN " + foreignObject + " " + read + " " + who, "BROKEN " + foreignObject + " " + write + " " + who, "BROKEN " + leakingList + " " + list + " " + who,
					"BROKEN " + roleMissing + " " + audit + " " + strings.TrimSuffix(who, ",root")}
				slices.Sort(want)
			}
			r := check(newMixedApp(bug).spec(teamActors, owners, read, write, list, audit))
			wantFound(t, name+", "+bug, r, want...)
		}
	}
}

// A visitor without a login is tried on both, and an invented login too.
func TestVisitorAndBothOwners(t *testing.T) {
	for _, owners := range [][]string{slices.Concat(noteUsers, noteTeams), slices.Concat(noteTeams, noteUsers)} {
		for _, bug := range []string{"teams without a login", "users without a login"} {
			r := check(newMixedApp(bug).spec(teamActors, owners))
			wantFound(t, bug, r, "BROKEN "+visitorGetsIn+" GET /notes/{id} "+Anonymous)
		}
	}
}

func TestInventedCookieAndBothOwners(t *testing.T) {
	for _, owners := range [][]string{slices.Concat(noteUsers, noteTeams), slices.Concat(noteTeams, noteUsers)} {
		for bug, want := range map[string][]string{"": nil, "teams with any cookie": {"BROKEN " + visitorGetsIn + " GET /notes/{id} " + InvalidSession}} {
			a := newMixedApp(bug)
			a.cookies = map[string]string{}
			s := a.spec(teamActors, owners)
			for i := range s.Actors {
				s.Actors[i].Login = func() (Auth, error) {
					value := rand.Text()
					a.cookies[value] = s.Actors[i].Name
					return func(r *http.Request) error { r.AddCookie(&http.Cookie{Name: "session", Value: value}); return nil }, nil
				}
			}
			wantFound(t, bug, check(s), want...)
		}
	}
}

// A wrong code is tried on both.
func TestCodeAndBothOwners(t *testing.T) {
	for _, owners := range [][]string{slices.Concat(noteUsers, noteTeams), slices.Concat(noteTeams, noteUsers)} {
		for bug, want := range map[string]int{"": 0, "teams need no code": 1} {
			r := check(newMixedApp(bug).spec(teamActors, owners, "GET /shared/{id}"))
			if len(r.findings) != want || want > 0 && r.findings[0].route != "GET /shared/{id}" {
				t.Errorf("%q, %v: want %d findings, got:\n%s", bug, owners, want, r)
			}
		}
	}
}

// Somebody in the group who can own nothing is tried on what the others in it have, also where only a role counts.
func TestRoleAndMates(t *testing.T) {
	a := newMixedApp("mates")
	r := check(a.spec(teamActors, []string{"ben", "carol", "root"}, "GET /audit/{id}"))
	if got := whoGotIn(r); !slices.Contains(got, "BROKEN "+roleMissing+" GET /audit/{id} anna,dave") {
		t.Errorf("want anna and dave on the audit page, got %q:\n%s", got, r)
	}
}

// A GET that changes only what a team has, is found too.
func TestGetChangesObjectOfGroup(t *testing.T) {
	for _, owners := range [][]string{slices.Concat(noteUsers, noteTeams), slices.Concat(noteTeams, noteUsers)} {
		r := check(newMixedApp("a visit changes what a team has").spec(teamActors, owners, "GET /notes/{id}/print"))
		if !slices.ContainsFunc(whoGotIn(r), func(s string) bool { return strings.HasPrefix(s, "BROKEN "+getWrites) }) {
			t.Errorf("%v: want %s, got:\n%s", owners, getWrites, r)
		}
	}
}

// A login that is over may still open what belongs to the group.
func TestEndedLoginAndGroup(t *testing.T) {
	for _, owners := range [][]string{slices.Concat(noteUsers, noteTeams), slices.Concat(noteTeams, noteUsers)} {
		for bug, want := range map[string][]string{"": nil, "teams after the end": {"BROKEN " + afterExpire + " GET /notes/{id} anna"}} {
			a := newMixedApp(bug)
			s := a.spec(teamActors, owners)
			s.Sessions = []Session{{Actor: "anna", Within: time.Millisecond, Expire: func(string) error {
				for i := range a.logins {
					a.over["anna#"+strconv.Itoa(i+1)] = true
				}
				return nil
			}}}
			wantFound(t, bug, check(s), want...)
		}
	}
}

// Two kinds in one address. The board belongs to a team, and the note to a user or a team: each of them is tried next to
// an own board.
func TestOwnersOfTwoKinds(t *testing.T) {
	const both = "GET /boards/{board}/notes/{id}"
	for name, owners := range map[string][]string{"users first": slices.Concat(noteUsers[:4], noteTeams), "teams first": slices.Concat(noteTeams, noteUsers[:4])} {
		for _, bug := range []string{"", "teams", "users", "mates", "mates at a board"} {
			a := newMixedApp(bug)
			s := a.spec(teamActors, owners, both)
			s.Rules["GET /notes/{id}"] = access.SignedIn // only the pair is asked for
			s.Objects["note"] = func(o Object) Object { o.Read = ""; return o }(s.Objects["note"])
			delete(s.Rules, "GET /notes/{id}")
			s.Routes = slices.DeleteFunc(s.Routes, func(p string) bool { return p == "GET /notes/{id}" })
			r := check(s)
			hit := slices.ContainsFunc(whoGotIn(r), func(s string) bool {
				return strings.HasPrefix(s, "BROKEN "+mixedIDs+" "+both) || strings.HasPrefix(s, "BROKEN "+foreignObject+" "+both)
			})
			if hit != (bug != "") || r.count(inconclusive) > 0 {
				t.Errorf("%s, %q: got:\n%s", name, bug, r)
			}
		}
	}
}

// Anna is first in another team than the one that she shares with ben, and so is he. His note next to a board of
// the team that both are in was never sent.
func TestMatesInTheirSecondGroup(t *testing.T) {
	const both = "GET /boards/{board}/notes/{id}"
	for bug, want := range map[string]bool{"": false, "mates at a board": true} {
		a := newMixedApp(bug)
		a.teams = map[string][]string{"anna": {"green", "red"}, "ben": {"blue", "red"}}
		s := a.spec([]string{"anna", "ben", "carol"}, []string{"anna", "ben"}, both)
		s.Objects["board"] = func(o Object) Object { o.Owners = []string{"green", "blue", "red"}; return o }(s.Objects["board"])
		s.skip(GroupMembers, "only anna and ben have notes")
		r := check(s)
		if got := slices.ContainsFunc(whoGotIn(r), func(s string) bool { return strings.HasPrefix(s, "BROKEN ") && strings.Contains(s, " "+both+" ") }); got != want {
			t.Errorf("%q: want a finding on the pair: %v, got:\n%s", bug, want, r)
		}
	}
}

// A token can be for fewer teams than its user is in. The board next to the note of this user must then be one that the
// token opens.
func TestTokenForOneOfTheGroups(t *testing.T) {
	const both = "GET /boards/{board}/notes/{id}"
	for bug, want := range map[string]bool{"": false, "mates at a board": true} {
		a := newMixedApp(bug)
		a.teams = map[string][]string{"anna": {"green", "red"}, "anna-token": {"red"}, "ben": {"red", "green"}, "carol": {"blue"}, "dave": {"blue"}}
		a.tokens = map[string]string{"anna-token": "anna"}
		s := a.spec([]string{"anna", "anna-token", "ben", "carol", "dave"}, noteUsers[:4], both)
		s.Actors[1].User = "anna"
		b := s.Objects["board"]
		b.Owners = []string{"green", "red", "blue"}
		s.Objects["board"] = b
		r := check(s)
		found := slices.ContainsFunc(whoGotIn(r), func(s string) bool { return strings.HasPrefix(s, "BROKEN ") && strings.Contains(s, " "+both+" ") })
		if found != want || !want && len(r.findings) > 0 || r.count(inconclusive) > 0 {
			t.Errorf("%q: want a finding on the pair: %v, got:\n%s", bug, want, r)
		}
	}
}

// New can give two users of a team the same note, one that the team has. Then the note of the other user is an own one,
// and opening it is no finding.
func TestSameNoteForTheTeam(t *testing.T) {
	a := newMixedApp("")
	a.teams = map[string][]string{"anna": {"green", "red"}, "ben": {"blue", "red"}, "carol": {"black"}}
	s := a.spec([]string{"anna", "ben", "carol"}, []string{"anna", "ben", "carol"}, "GET /boards/{board}/notes/{id}")
	b := s.Objects["board"]
	b.Owners = []string{"green", "blue", "red", "black"}
	s.Objects["board"] = b
	o := s.Objects["note"]
	fresh, shared := o.New, Params(nil)
	o.New = func(owner, m string) (Params, error) {
		if owner == "carol" {
			return fresh(owner, m)
		}
		if shared == nil {
			var err error
			shared, err = fresh("red", m)
			return shared, err
		}
		id, err := strconv.Atoi(shared["id"])
		if err == nil {
			a.things["note"][id].text += " " + m
		}
		return shared, err
	}
	s.Objects["note"] = o
	s.skip(GroupMembers, "only anna and ben are in a team together")
	if r := check(s); slices.ContainsFunc(whoGotIn(r), func(s string) bool { return strings.Contains(s, " "+mixedIDs+" ") }) {
		t.Errorf("want no %s, got:\n%s", mixedIDs, r)
	}
}

// The rule is about the board of a team, and the note next to it belongs to one user. Everybody in the team is tried
// with an own note, and with that of another user in it.
func TestNoteNextToTheBoardOfTheTeam(t *testing.T) {
	const both = "GET /boards/{board}/notes/{id}"
	for bug, want := range map[string][]string{"": nil, "mates at a board": {"BROKEN " + mixedIDs + " " + both + " anna,ben,carol,dave"}} {
		s := newMixedApp(bug).spec(teamActors, noteUsers[:4], both)
		delete(s.Rules, "GET /notes/{id}")
		s.Routes = slices.DeleteFunc(s.Routes, func(p string) bool { return p == "GET /notes/{id}" })
		s.Rules[both] = access.Owner("board").Param("id", "note", "id")
		s.Requests[both] = Request{}
		o := s.Objects["note"]
		o.Read = ""
		s.Objects["note"] = o
		wantFound(t, bug, check(s), want...)
	}
}

// Only a user can own a board here, and a note can also belong to a team. So nobody who owns both is a team.
func TestNoteOfAnotherTeamNextToTheBoard(t *testing.T) {
	const both = "GET /boards/{board}/notes/{id}"
	for bug, want := range map[string][]string{"": nil, "teams": {"BROKEN " + mixedIDs + " " + both + " anna,ben,carol,dave,root"}} {
		for _, owners := range [][]string{slices.Concat(noteUsers, noteTeams), slices.Concat(noteTeams, noteUsers)} {
			s := newMixedApp(bug).spec(teamActors, owners, both)
			delete(s.Rules, "GET /notes/{id}")
			s.Routes = slices.DeleteFunc(s.Routes, func(p string) bool { return p == "GET /notes/{id}" })
			s.Rules[both] = access.Owner("board").Param("id", "note", "id")
			o := s.Objects["note"]
			o.Read = ""
			s.Objects["note"] = o
			b := s.Objects["board"]
			b.Owners = nil
			s.Objects["board"] = b
			wantFound(t, bug, check(s), want...)
		}
	}
}

// Everybody who is signed in is in the only group, so nobody tries what belongs to it.
func TestNobodyOutsideTheGroup(t *testing.T) {
	const title = "nobody is tried on an object of the kind note that belongs to a group"
	r := check(newMixedApp("").spec([]string{"anna", "ben"}, []string{"anna", "ben", "red"}))
	if r.count(inconclusive) == 0 || !strings.Contains(r.String(), title) {
		t.Errorf("want INCONCLUSIVE, got:\n%s", r)
	}
	r = check(newMixedApp("").spec([]string{"anna", "ben", "root"}, []string{"anna", "ben", "red"}))
	if strings.Contains(r.String(), title) {
		t.Errorf("root is not in the group, got:\n%s", r)
	}
}

// The snapshot keeps the two apart, and a hole in one does not hide the other.
func TestSnapshotOfBothOwners(t *testing.T) {
	for bug, want := range map[string]map[string]string{
		"":      {"own": getsIn, "of a group of the actor": getsIn, "of another user in the same group": refused, "of another user": refused, "of another group": refused},
		"teams": {"own": getsIn, "of a group of the actor": getsIn, "of another user in the same group": refused, "of another user": refused, "of another group": breaksIn},
		"users": {"own": getsIn, "of a group of the actor": getsIn, "of another user in the same group": refused, "of another user": breaksIn, "of another group": refused},
		"both":  {"own": getsIn, "of a group of the actor": getsIn, "of another user in the same group": breaksIn, "of another user": breaksIn, "of another group": breaksIn},
	} {
		r := check(newMixedApp(bug).spec(teamActors, slices.Concat(noteUsers, noteTeams)))
		got := map[string]string{}
		for _, u := range r.access["GET /notes/{id}"] {
			if u.Actor != "anna" {
				continue
			}
			if old, twice := got[u.Object]; twice {
				t.Errorf("%q: two lines %q for anna: %s and %s", bug, u.Object, old, u.Result)
			}
			got[u.Object] = u.Result
		}
		if len(got) != len(want) {
			t.Errorf("%q: got %v", bug, got)
		}
		for object, result := range want {
			if got[object] != result {
				t.Errorf("%q, %s: want %q, got %q", bug, object, result, got[object])
			}
		}
	}
}
