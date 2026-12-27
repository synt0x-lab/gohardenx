package attack

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
)

// A rule without an owner: can those whom it refuses tell that the object exists?

const (
	closeTicket = "POST /tickets/{n}/close"
	readTicket  = "GET /tickets/{n}"
)

// tickets belong to nobody. Administrators close them, and those in readers may read them.
func tickets(refuse func(exists bool) (int, string), readers access.Rule, mayRead func(name string) bool) Spec {
	a := newTiny()
	open := map[string]string{}
	a.HandleFunc(readTicket, func(w http.ResponseWriter, r *http.Request) {
		text, ok := open[r.PathValue("n")]
		if !ok || !mayRead(who(r)) {
			http.NotFound(w, r)
			return
		}
		_, _ = fmt.Fprint(w, text)
	})
	a.HandleFunc(closeTicket, a.in(func(w http.ResponseWriter, r *http.Request) {
		text, ok := open[r.PathValue("n")]
		if who(r) != "root" {
			status, text := refuse(ok)
			w.WriteHeader(status)
			_, _ = fmt.Fprint(w, text)
			return
		}
		if !ok {
			http.NotFound(w, r)
			return
		}
		open[r.PathValue("n")] = text + " closed"
	}))
	s := a.spec()
	s.Rules[readTicket], s.Rules[closeTicket] = readers, access.Roles("admin").On("ticket")
	s.Objects = map[string]Object{"ticket": {Read: readTicket, ReadAs: "root", Missing: Params{"n": "0"},
		New: func(_, marker string) (Params, error) {
			a.n++
			open[fmt.Sprint(a.n)] = marker
			return Params{"n": fmt.Sprint(a.n), "other": "x"}, nil
		}}}
	return s
}

func TestRoleAndMissing(t *testing.T) {
	always := func(status int, text string) func(bool) (int, string) {
		return func(bool) (int, string) { return status, text }
	}
	leaks := func(exists bool) (int, string) {
		if exists {
			return http.StatusForbidden, ""
		}
		return http.StatusNotFound, ""
	}
	admins := access.Roles("admin").On("ticket")
	root := func(name string) bool { return name == "root" }
	everybody := func(name string) bool { return name != "" }
	const line = "\nNot checked whether a refused actor can tell that the object exists."
	for name, tt := range map[string]struct {
		refuse  func(bool) (int, string)
		readers access.Rule
		mayRead func(string) bool
		change  func(s *Spec)
		want    string // in the report; the others are green
		listed  string
	}{
		"403 for all, before it is looked up": {always(http.StatusForbidden, ""), admins, root, nil, "", ""},
		"404 for all":                         {always(http.StatusNotFound, ""), admins, root, nil, "", ""},
		"403, and 404 if there is none": {leaks, admins, root, nil,
			"BROKEN  GHX-ACCESS-07  " + closeTicket + ": a foreign object can be told from a missing one [CWE-204]\n  actors:   anna, ben\n", ""},
		"another text": {func(exists bool) (int, string) { return http.StatusForbidden, fmt.Sprintf("exists: %t", exists) }, admins, root, nil, "BROKEN  GHX-ACCESS-07", ""},
		// They see the ticket anyway, and only may not close it.
		"everybody may read it": {leaks, access.SignedIn.On("ticket"), everybody, nil, "", ""},
		"one role may read it": {leaks, access.Roles("admin", "viewer").On("ticket"), func(name string) bool { return name == "root" || name == "ben" }, func(s *Spec) {
			s.Actors[1].Role = "viewer"
		}, "GHX-ACCESS-07  " + closeTicket + ": a foreign object can be told from a missing one [CWE-204]\n  actors:   anna\n", ""},
		"existence is no secret": {leaks, admins, root, func(s *Spec) { s.Rules[closeTicket] = admins.RevealsExistence() }, "", ""},
		"no Missing": {leaks, admins, root, func(s *Spec) {
			o := s.Objects["ticket"]
			o.Missing = nil
			s.Objects["ticket"] = o
		}, "", "  " + readTicket + "\n  " + closeTicket + "\n"},
		"Missing does not fit": {leaks, admins, root, func(s *Spec) {
			o := s.Objects["ticket"]
			o.Missing = Params{"other": "0"}
			s.Objects["ticket"] = o
		}, "", closeTicket + ": Missing of ticket has {other}, and the request uses {n}\n"},
		// As before: a page that is no refusal does not become one because it is always the same.
		"always answered with 200": {always(http.StatusOK, "thank you"), admins, root, nil, "INCONCLUSIVE  " + closeTicket + ": cannot tell success from refusal", ""},
		// A visitor has no ticket of their own, so nothing else reports the 200.
		"a visitor gets 200": {always(http.StatusForbidden, ""), admins, root, func(s *Spec) {
			inner := s.Target.do
			s.Target.do = func(r *http.Request) exchange {
				out := inner(r)
				if r.Method == http.MethodPost && out.status == http.StatusUnauthorized {
					out.status, out.body = http.StatusOK, "thank you"
				}
				return out
			}
		}, "INCONCLUSIVE  " + closeTicket + ": cannot tell success from refusal\n  actors:   " + Anonymous + "\n", ""},
		"Missing exists": {always(http.StatusForbidden, ""), admins, root, func(s *Spec) {
			o := s.Objects["ticket"]
			o.Missing, _ = o.New("", "somebody else's")
			s.Objects["ticket"] = o
			s.Target = jsonTickets(s.Target)
		}, "INCONCLUSIVE  Missing of ticket names an object that exists", ""},
	} {
		s := tickets(tt.refuse, tt.readers, tt.mayRead)
		if tt.change != nil {
			tt.change(&s)
		}
		r := check(s)
		text := r.String()
		if (tt.want == "") != r.green() || !strings.Contains(text, tt.want) || !strings.Contains(text, tt.listed) || strings.Contains(text, line) != (tt.listed != "") {
			t.Errorf("%s: want %q and %q, got:\n%s", name, tt.want, tt.listed, r)
		}
		// The ID is old, so the finding itself must say why a green test fails, and what to do.
		if fresh := strings.Contains(text, "  new:      for a rule without an owner, this attack is new in v0.3.0") && strings.Contains(text, "say so with RevealsExistence in the rule"); fresh != strings.Contains(tt.want, foreignShows) {
			t.Errorf("%s: the line about the new version is wrong:\n%s", name, r)
		}
	}
}

// jsonTickets makes a JSON object of what Read shows.
func jsonTickets(target Target) Target {
	inner := target.do
	target.do = func(r *http.Request) exchange {
		out := inner(r)
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/tickets/") && out.status == http.StatusOK {
			out.body = fmt.Sprintf(`{"text": %q}`, out.body)
		}
		return out
	}
	return target
}

// "GET /latest" shows a ticket, but its request names none. So no Missing would fit, and it must not
// be asked for.
func TestRoleAndUnnamedObject(t *testing.T) {
	const latest = "GET /latest"
	a := newTiny()
	last := ""
	a.HandleFunc(latest, a.in(func(w http.ResponseWriter, r *http.Request) {
		if who(r) != "root" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = fmt.Fprint(w, last)
	}))
	s := a.spec()
	s.Rules[latest] = access.Roles("admin").On("ticket")
	s.Objects = map[string]Object{"ticket": {Missing: Params{"n": "0"}, New: func(_, marker string) (Params, error) {
		a.n++
		last = marker
		return Params{"n": fmt.Sprint(a.n)}, nil
	}}}
	r := check(s)
	if text := r.String(); !r.green() || !slices.Contains(r.attacked, latest) || strings.Contains(text, "Not checked whether a refused actor") || strings.Contains(text, "no key") {
		t.Errorf("want green, and nothing about Missing, got:\n%s", text)
	}
}

// Only anna can own a ticket. She may not close it, and learns nothing from an answer that says that it
// exists: it is her own.
func TestRoleAndOwnObject(t *testing.T) {
	a := newTiny()
	open, owners := map[string]string{}, map[string]string{}
	forbidden := 0
	visible := func(r *http.Request) bool {
		return who(r) == "root" || who(r) != "" && who(r) == owners[r.PathValue("n")]
	}
	a.HandleFunc(readTicket, func(w http.ResponseWriter, r *http.Request) {
		if text, ok := open[r.PathValue("n")]; ok && who(r) == "root" {
			_, _ = fmt.Fprint(w, text)
			return
		}
		http.NotFound(w, r)
	})
	a.HandleFunc(closeTicket, a.in(func(w http.ResponseWriter, r *http.Request) {
		text, ok := open[r.PathValue("n")]
		switch {
		case !ok || !visible(r):
			http.NotFound(w, r)
		case who(r) != "root":
			forbidden++
			w.WriteHeader(http.StatusForbidden)
		default:
			open[r.PathValue("n")] = text + " closed"
		}
	}))
	s := a.spec()
	s.Rules[readTicket], s.Rules[closeTicket] = access.Roles("admin").On("ticket"), access.Roles("admin").On("ticket")
	s.Objects = map[string]Object{"ticket": {Read: readTicket, ReadAs: "root", Owners: []string{"anna"}, Missing: Params{"n": "0"},
		New: func(owner, marker string) (Params, error) {
			a.n++
			n := fmt.Sprint(a.n)
			open[n], owners[n] = marker, owner
			return Params{"n": n}, nil
		}}}
	if r := check(s); !r.green() || forbidden == 0 {
		t.Errorf("want green, and anna refused with 403, which happened %d times, got:\n%s", forbidden, r)
	}
}
