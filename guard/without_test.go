package guard_test

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/guard"
	"github.com/synt0x-lab/gohardenx/internal/seam"
)

// lacking returns the handler without these defences, and what it tells the test.
func lacking(t testing.TB, h http.Handler, names ...string) (http.Handler, *[]string) {
	t.Helper()
	ran := &[]string{}
	for _, name := range names {
		var err error
		if h, err = seam.Without(h, name, func() { *ran = append(*ran, name) }); err != nil {
			t.Fatal(err)
		}
	}
	return h, ran
}

// lenient is expected, for an application that lacks some parts of the rules, in simple words again.
func lenient(branches []branch, user string, list []string, ownsAll, noSignIn, noRoles, noOwner bool) bool {
	if user == "" && !noSignIn {
		return slices.ContainsFunc(branches, func(b branch) bool { return b.public })
	}
	return slices.ContainsFunc(branches, func(b branch) bool {
		role := noRoles || slices.ContainsFunc(b.roles, func(s string) bool { return slices.Contains(list, s) })
		switch {
		case b.public, b.signedIn:
			return true
		case b.owner:
			return (b.roles == nil || role) && (noOwner || ownsAll && user != "")
		}
		return role
	})
}

// Every rule, user and object, without each part of the rules and without two of them.
func TestWithoutParts(t *testing.T) {
	parts := []branch{
		{public: true}, {signedIn: true}, {roles: []string{"admin"}}, {roles: []string{"user", "token"}},
		{owner: true}, {owner: true, roles: []string{"user"}}, {owner: true, roles: []string{"token", "admin"}},
	}
	names := []string{"sign-in", "roles", "owner"}
	told := map[string]int{}
	for set := 1; set < 1<<len(parts); set++ {
		var branches []branch
		var rules []access.Rule
		for i, b := range parts {
			if set>>i&1 == 1 {
				branches, rules = append(branches, b), append(rules, b.rule())
			}
		}
		rule := access.AnyOf(rules...)
		owner := slices.ContainsFunc(branches, func(b branch) bool { return b.owner })
		if owner {
			rule = rule.Param("folder", "folder", "id")
		}
		a := newApp(access.Rules{"POST /folders/{folder}/notes/{id}": rule, "GET /own/{id}": access.Owner("note").WithRole("user"), "GET /nobody": access.Nobody},
			"POST /folders/{folder}/notes/{id}", "GET /own/{id}", "GET /nobody")
		if owner && !branches[0].public {
			a.config.Owns["folder"] = ownsByName
		}
		complete := a.start(t)
		for out := 1; out < 8; out++ {
			var gone []string
			for i, name := range names {
				if out>>i&1 == 1 {
					gone = append(gone, name)
				}
			}
			h, ran := lacking(t, complete, gone...)
			for _, who := range []string{"", "anna", "anna,user", "anna,admin", "anna,token"} {
				user, list, _ := strings.Cut(who, ",")
				held := strings.Split(list, ",")
				for address, owns := range map[string]bool{"/folders/anna-1/notes/anna-1": true, "/folders/ben-1/notes/anna-1": false, "/folders/anna-1/notes/ben-1": false, "/folders/9/notes/9": false} {
					may := func(noSignIn, noRoles, noOwner bool) bool {
						return lenient(branches, user, held, owns, noSignIn, noRoles, noOwner)
					}
					before, after := may(false, false, false), may(out&1 > 0, out&2 > 0, out&4 > 0)
					*ran = nil
					a.asked.Store(0)
					rec, reached := a.ask(h, "POST", address, who)
					if (rec.Code == 200) != after || (reached != "") != after {
						t.Fatalf("%+v without %v: %s as %q: got %d", branches, gone, address, who, rec.Code)
					}
					if a.asked.Load() > 1 {
						t.Fatalf("%+v: User was asked %d times", branches, a.asked.Load())
					}
					if before == after && len(*ran) > 0 || before != after && len(*ran) == 0 {
						t.Fatalf("%+v without %v: %s as %q: allowed before: %v, now: %v, and it told the test %v", branches, gone, address, who, before, after, *ran)
					}
					for i, name := range names {
						// Alone, a part tells of itself exactly if it made the difference. Of two, one that has
						// nothing to do with it does not.
						only, others := may(i == 0, i == 1, i == 2), may(i != 0 && out&1 > 0, i != 1 && out&2 > 0, i != 2 && out&4 > 0)
						if want := out>>i&1 == 1 && !before && after && (only || !others); want != slices.Contains(*ran, name) {
							t.Fatalf("%+v without %v: %s as %q: it told the test %v", branches, gone, address, who, *ran)
						}
					}
					for _, name := range *ran {
						told[name]++
					}
					// The handler that guard returned stays complete.
					if rec, _ := a.ask(complete, "POST", address, who); (rec.Code == 200) != before {
						t.Fatalf("%+v, complete: %s as %q: got %d", branches, address, who, rec.Code)
					}
				}
			}
		}
	}
	for _, name := range names {
		if told[name] < 100 {
			t.Errorf("only %d requests got in because of the loss of %s", told[name], name)
		}
	}
}

// What is no refusal of one of the parts stays closed.
func TestWithoutPartsStaysClosed(t *testing.T) {
	broken := errors.New("no database")
	for name, change := range map[string]func(*guard.Config){
		"User fails": func(c *guard.Config) {
			c.User = func(*http.Request) (guard.User, error) {
				return guard.User{ID: "anna", Roles: []string{"user"}}, broken
			}
		},
		"Owns fails": func(c *guard.Config) {
			c.Owns["note"] = func(context.Context, guard.User, map[string]string) (bool, error) { return true, broken }
		},
		"roles without an ID": func(c *guard.Config) {
			c.User = func(*http.Request) (guard.User, error) { return guard.User{Roles: []string{"user"}}, nil }
		},
		"an unknown role": func(c *guard.Config) {
			c.User = func(*http.Request) (guard.User, error) { return guard.User{ID: "anna", Roles: []string{"other"}}, nil }
		},
	} {
		for _, names := range [][]string{{"sign-in"}, {"roles"}, {"owner"}, {"sign-in", "roles", "owner"}} {
			a := newApp(access.Rules{"GET /notes/{id}": access.AnyOf(access.Owner("note").WithRole("user"), access.Roles("admin"))}, "GET /notes/{id}")
			change(&a.config)
			h, ran := lacking(t, a.start(t), names...)
			if rec, reached := a.ask(h, "GET", "/notes/anna-1", "anna,user"); rec.Code != 500 || reached != "" || len(*ran) > 0 {
				t.Errorf("%s, without %v: got %d, and it told the test %v", name, names, rec.Code, *ran)
			}
			if strings.Count(a.log.String(), "\n") != 1 {
				t.Errorf("%s, without %v: the log has %s", name, names, &a.log)
			}
		}
	}
	a := newApp(access.Rules{
		"GET /nobody": access.Nobody, "GET /public": access.Public, "GET /own/{id}": access.Owner("note").WithRole("user"), "GET /shared/{id}": access.Link("note", "code"),
		"POST /move": access.Owner("note").WithRole("user"), "GET /in": access.SignedIn,
	}, "GET /nobody", "GET /public", "GET /own/{id}", "GET /shared/{id}", "/move", "GET /in")
	a.config.Basics.Off = []guard.Off{reason("link", "GET /shared/{id}"), reason("owner", "POST /move")}
	complete := a.start(t)
	h, ran := lacking(t, complete, "sign-in", "roles", "owner")
	for target, want := range map[string]int{"GET /nobody": 404, "GET /none": 404, "PUT /move": 405, "GET /public": 200, "GET /shared/1": 200} {
		method, address, _ := strings.Cut(target, " ")
		if rec, _ := a.ask(h, method, address, "root,admin"); rec.Code != want || len(*ran) > 0 {
			t.Errorf("%s: got %d, and it told the test %v", target, rec.Code, *ran)
		}
	}
	// A visitor without the check of the login is the zero User.
	h, ran = lacking(t, complete, "sign-in")
	a.as = nil
	if rec, _ := a.ask(h, "GET", "/in", ""); rec.Code != 200 || len(a.as) != 1 || a.as[0].ID != "" || !slices.Equal(*ran, []string{"sign-in"}) {
		t.Errorf("a visitor: got %d as %+v, and it told the test %v", rec.Code, a.as, *ran)
	}
}

// Owns is asked again only if a second answer is needed.
func TestWithoutPartsAsksOnce(t *testing.T) {
	calls := 0
	a := newApp(access.Rules{"GET /notes/{id}": access.AnyOf(access.Owner("note").WithRole("user"), access.Roles("admin"))}, "GET /notes/{id}")
	a.config.Owns["note"] = func(context.Context, guard.User, map[string]string) (bool, error) { calls++; return false, nil }
	complete := a.start(t)
	for name, want := range map[string]map[string]int{ // calls, by the user
		"sign-in": {"": 0, "anna,user": 1, "anna,token": 0}, "roles": {"": 0, "anna,user": 1, "anna,token": 0}, "owner": {"": 0, "anna,user": 1, "anna,token": 0},
	} {
		h, _ := lacking(t, complete, name)
		for _, user := range slices.Sorted(maps.Keys(want)) {
			calls = 0
			if a.ask(h, "GET", "/notes/1", user); calls != want[user] {
				t.Errorf("without %s, %q: Owns was asked %d times, want %d", name, user, calls, want[user])
			}
		}
	}
}

func TestWithoutWrongName(t *testing.T) {
	a := newApp(access.Rules{"GET /in": access.SignedIn, "GET /all": access.Public}, "GET /in", "GET /all")
	clear(a.config.Owns)
	h := a.start(t)
	b := newApp(access.Rules{"GET /all": access.Public, "GET /nobody": access.Nobody}, "GET /all", "GET /nobody")
	clear(b.config.Owns)
	for _, c := range []struct {
		h          http.Handler
		name, want string
	}{
		{h, "link", `WithRules has no defence "link"; it has headers, cache, host, csrf, body, sign-in, roles and owner`},
		{h, "host", `Basics.Hosts is empty, so there is no "host" to take out`},
		{h, "roles", `no rule needs "roles", so there is nothing to take out`},
		{h, "owner", `no rule needs "owner", so there is nothing to take out`},
		{b.start(t), "sign-in", `no rule needs "sign-in", so there is nothing to take out`},
	} {
		if out, err := seam.Without(c.h, c.name, func() {}); out != nil || err == nil || err.Error() != c.want {
			t.Errorf("%s: got %v, want %s", c.name, err, c.want)
		}
	}
	// Each place where a rule may name a role is one.
	for _, rule := range []access.Rule{access.Roles("admin"), access.Owner("note").WithRole("user")} {
		a := newApp(access.Rules{"GET /notes/{id}": rule}, "GET /notes/{id}")
		if len(rule.Grants[0].Roles) > 0 {
			clear(a.config.Owns)
		}
		lacking(t, a.start(t), "roles")
	}
	once, _ := lacking(t, h, "sign-in")
	if _, err := seam.Without(once, "sign-in", func() {}); err == nil || err.Error() != `"sign-in" was taken out before` {
		t.Errorf("twice: got %v", err)
	}
}

// The method is compared letter by letter, as everywhere in HTTP.
func TestMethodIsExact(t *testing.T) {
	a := newApp(access.Rules{"GET /all": access.Public, "POST /all": access.Public, "GET /one": access.Public}, "/all", "GET /one")
	clear(a.config.Owns)
	h := a.start(t)
	for _, method := range []string{"get", "Get", "gET", "post", "head", "Head"} {
		for _, address := range []string{"/all", "/one"} {
			if rec, reached := a.ask(h, method, address, ""); rec.Code != 405 || reached != "" {
				t.Errorf("%s %s: got %d and reached %q", method, address, rec.Code, reached)
			}
		}
	}
}

// The test compares the rules as they were when guard read them.
func TestRulesForTheTest(t *testing.T) {
	list := []string{"admin", "user"}
	kinds, params := []string{"note"}, map[string]access.ParamRef{"id": {Object: "note", Key: "id"}}
	rule := access.Rule{Grants: []access.Grant{{Who: access.WhoRole, Roles: list}, {Who: access.WhoOwner, Object: "note", WithRoles: slices.Clone(list)}}, Objects: kinds, Params: params}
	a := newApp(access.Rules{"GET /notes/{id}": rule}, "GET /notes/{id}")
	h := a.start(t)
	list[0], rule.Grants[1].WithRoles[0], rule.Grants[0].Who, kinds[0] = "token", "token", access.WhoAnyone, "other"
	params["id"] = access.ParamRef{}
	r := httptest.NewRequest("GET", "/notes/1", nil)
	ctx, met := seam.Listen(r.Context())
	h.ServeHTTP(httptest.NewRecorder(), r.WithContext(ctx))
	all := met.Guards()
	if len(all) != 1 || len(all[0].Guard.Rules) != 1 {
		t.Fatalf("got %+v", all)
	}
	got := all[0].Guard.Rules["GET /notes/{id}"]
	if got.Grants[0].Who != access.WhoRole || got.Grants[0].Roles[0] != "admin" || got.Grants[1].WithRoles[0] != "admin" || got.Objects[0] != "note" || got.Params["id"].Key != "id" {
		t.Errorf("got %+v", got)
	}
}
