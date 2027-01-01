package attack

import (
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
)

// evidenceOf returns the evidence of a finding, to accept it.
func evidenceOf(r *report, id string, route ...string) string {
	for _, f := range r.findings {
		if f.id == id && (len(route) == 0 || f.route == route[0]) {
			return f.evidence
		}
	}
	return "nothing was found"
}

// way is an attack that succeeds in one way first, and in another one later.
type way struct {
	id, route     string
	before, after func(t *testing.T) Spec
	was, is       string // in the file
}

// ways has every attack in severalWays.
func ways() map[string]way {
	fields := func(open ...string) func(*testing.T) Spec {
		return func(*testing.T) Spec { return twoFields(open...) }
	}
	links := func(opens func(d *linkDraft, sent *string) bool) func(*testing.T) Spec {
		return func(*testing.T) Spec {
			a := newLinkApp("query")
			a.opens = opens
			s := a.spec()
			s.Trace = nil
			return s
		}
	}
	shorter := func(d *linkDraft, sent *string) bool {
		return sent != nil && len(*sent) >= len(d.code)-1 && strings.HasPrefix(d.code, *sent)
	}
	anything := func(d *linkDraft, sent *string) bool { return sent != nil && *sent != "" }
	redirects := func(good func(name, to string) bool) func(*testing.T) Spec {
		return func(*testing.T) Spec {
			return redirecting(func(r *http.Request) string {
				for _, name := range []string{"next", "url"} {
					if to := r.URL.Query().Get(name); to != "" && good(name, to) {
						return to
					}
				}
				return "/"
			})
		}
	}
	own := func(to string) bool {
		return strings.HasPrefix(to, "/") && !strings.HasPrefix(to, "//") && !strings.ContainsAny(to, "\\\t")
	}
	named := func(names func(*http.Request) string, from string) func(*testing.T) Spec {
		return func(*testing.T) Spec { return overriding{names: names, from: from}.spec() }
	}
	origin := func(ok func(string) bool, method string) func(*testing.T) Spec {
		return func(*testing.T) Spec {
			return around("PUT", crossOrigin(func(o string) (string, bool) { return map[bool]string{true: o}[ok(o)], true }, method, method == "GET"))
		}
	}
	written := func(refused func(*http.Request) bool) func(*testing.T) Spec {
		return func(*testing.T) Spec {
			a, s := editor("POST")
			return withLogin(s, refuse(refused, a), "cookie")
		}
	}
	form := func(change func(*formApp)) func(*testing.T) Spec {
		return func(t *testing.T) Spec {
			a := newFormApp(t, false)
			change(a)
			return a.spec()
		}
	}
	hosts := func(fits func(host, name string) bool) func(*testing.T) Spec {
		return func(*testing.T) Spec {
			return hosted(func(r *http.Request) bool { return fits(r.Host, "app.example.com") }, refuseHost)
		}
	}
	endsWith := func(end string) func(string, string) bool {
		return func(host, _ string) bool { return strings.HasSuffix(host, end) }
	}
	limits := func(most int) func(*testing.T) Spec {
		return func(*testing.T) Spec {
			s := newTicketApp(false).spec()
			s.Races[0].Most = most
			return s
		}
	}
	logged := func(fields ...string) func(*testing.T) Spec {
		return func(t *testing.T) Spec {
			s := newFormApp(t, false).spec()
			(&logbook{}).logging(&s, func(r *http.Request, _ http.Header) string {
				return map[bool]string{true: sessionOf(r)}[slices.Contains(fields, "session")] + " " + map[bool]string{true: r.PostForm.Get("password")}[slices.Contains(fields, "password")]
			})
			return s
		}
	}
	known := func(id string, a *formApp) bool { _, live := a.known(id); return live }
	every := func(string) bool { return true }
	null := func(o string) bool { return o == "null" }
	fetch := func(r *http.Request) bool { return r.Header.Get("Sec-Fetch-Site") == "cross-site" }
	return map[string]way{
		"another field": {extraField, "POST /profile", fields("newsletter"), fields("admin"), "the field newsletter", "the field admin"},
		"one more code": {withoutRightCode, "GET /drafts/{id}", links(shorter), links(anything), "one character short", "one character changed at the start"},
		"another parameter": {openRedirect, "GET /go", redirects(func(name, to string) bool { return name == "next" || own(to) }),
			redirects(func(name, to string) bool { return name == "url" || own(to) }), "the parameter next, written like", "the parameter url, written like"},
		"one more address": {openRedirect, "GET /go", redirects(func(name, to string) bool { return name == "next" && !strings.Contains(to, "//") }),
			redirects(func(name, _ string) bool { return name == "next" }), `written like /\attacker.example/`, `written like https://attacker.example/`},
		"another method":     {otherMethod, "PUT " + spaceDoc, named(inHeader("X-HTTP-Method-Override"), "GET"), named(inHeader("X-HTTP-Method-Override"), "POST"), "GET with", "POST with"},
		"one more method":    {otherMethod, "PUT " + spaceDoc, named(inHeader("X-HTTP-Method-Override"), "GET"), named(inHeader("X-HTTP-Method-Override"), "GET POST"), "GET with", "POST with"},
		"another origin":     {foreignRead, "GET /me", origin(null, "GET"), origin(every, "GET"), "Origin: null", "Origin: " + crossSite},
		"a write from there": {foreignWrite, putNote, origin(null, "PUT"), origin(every, "PUT"), "Origin: null", "Origin: " + crossSite},
		"every browser":      {crossSiteWrite, "POST /docs/{n}", written(fetch), written(func(*http.Request) bool { return false }), "Origin: " + crossSite, "Sec-Fetch-Site: cross-site"},
		"a kept session":     {keptSession, signingIn, form(func(a *formApp) { a.keeps = func(id string) bool { return known(id, a) } }), form(func(a *formApp) { a.keeps = func(string) bool { return true } }), "a value of a session of another user", "a value that was invented"},
		"another host":       {foreignHostAnswered, "GET /account", hosts(strings.HasPrefix), hosts(strings.HasSuffix), hostBegins, hostEnds},
		"one more host":      {foreignHostAnswered, "GET /account", hosts(strings.HasPrefix), hosts(strings.Contains), hostBegins, hostEnds},
		"another domain":     {foreignHostAnswered, "GET /account", hosts(endsWith(".example.com")), hosts(endsWith("example.com")), hostEnds, endsWithout(1)},
		"every host":         {foreignHostAnswered, "GET /account", hosts(strings.HasSuffix), hosts(func(string, string) bool { return true }), hostEnds, otherHost},
		"another ID": {mixedIDs, getIssue, func(*testing.T) Spec { return newTracker("child", false).spec() }, func(*testing.T) Spec { return newTracker("parent", false).spec() },
			"an own {p} and a foreign {n}", "an own {n} and a foreign {p}"},
		"another kind":          {leakingList, "GET /all", twoKinds("note"), twoKinds("invoice"), "objects of the kind note", "objects of the kind invoice"},
		"without a length":      {unlimitedBody, putBig, reading(true), reading(false), "a body with its Content-Length", "a body without Content-Length"},
		"without a token":       {subdomainWrite, "POST /docs/{n}", siblings(true), siblings(false), "the CSRF token of somebody else", "an Origin in the same domain, Sec-Fetch-Site: same-site"},
		"a visitor changes it":  {visitorGetsIn, putNote, notes(access.SignedIn.On("doc"), Anonymous, false), notes(access.SignedIn.On("doc"), Anonymous, true), showsIt, changesIt},
		"any cookie changes it": {visitorGetsIn, savedNote, anyCookie(false), anyCookie(true), showsIt, changesIt},
		"any cookie is enough":  {visitorGetsIn, savedNote, anyCookieAnswers, anyCookie(true), answersIt, changesIt},
		"a role changes it":     {roleMissing, putNote, notes(access.Roles("admin").On("doc"), "ben", false), notes(access.Roles("admin").On("doc"), "ben", true), showsIt, changesIt},
		"an owner changes it":   {ownerRole, putNote, notes(access.Owner("doc").WithRole("user"), "root", false), notes(access.Owner("doc").WithRole("user"), "root", true), showsIt, changesIt},
		"others change it":      {foreignObject, putNote, notes(access.Owner("doc"), "ben", false), notes(access.Owner("doc"), "ben", true), showsIt, changesIt},
		"a code changes it":     {withoutRightCode, "POST /drafts/{id}", linkWrites(shorter, false), linkWrites(shorter, true), showsIt, changesIt},
		"another code does":     {foreignCode, "POST /drafts/{id}", linkWrites(nil, false), linkWrites(nil, true), showsIt, changesIt},
		"a site changes it":     {crossSiteWrite, "POST /docs/{n}", showing(false), showing(true), answersIt, changesIt},
		"an ID changes it":      {mixedIDs, putIssue, mixedWrite(false), mixedWrite(true), showsIt, changesIt},
		"readable cookie":       {cookieScript, "POST /login", cookies("one=x; Secure; SameSite=Lax"), cookies("two=x; Secure; SameSite=Lax"), "the cookie one", "the cookie two"},
		"cookie for everybody":  {cookieSameSite, "POST /login", cookies("one=x; Secure; HttpOnly"), cookies("one=x; Secure; HttpOnly; SameSite=None"), noSameSite, fromAnyway},
		"another cookie":        {cookieSameSite, "POST /login", cookies("one=x; Secure; HttpOnly"), cookies("two=x; Secure; HttpOnly"), "the cookie one", "the cookie two"},
		"another limit":         {limitOverrun, buying, limits(1), limits(2), "more than 1 took effect", "more than 2 took effect"},
		"another secret":        {secretInLog, account, logged("session"), logged("password"), "cookie session", "password"},
		"cookie without HTTPS":  {cookieSecure, "POST /login", cookies("one=x; HttpOnly; SameSite=Lax"), cookies("two=x; HttpOnly; SameSite=Lax"), "the cookie one", "the cookie two"},
		"another owner":         {extraField, addItem, gives("ben"), gives("root"), "the field owner, for ben", "the field owner, for root"},
		"one more owner":        {extraField, addItem, gives("ben"), gives("ben", "root"), "the field owner, for ben", "the field owner, for root"},
		"told by more":          {knownAccount, signingIn, form(tells("no such account")), form(tells("no such account here")), "the status", "the body"},
		"told in another way": {knownAccount, signingIn, form(func(a *formApp) { a.fails = a.says("wrong password", "no such account") }), form(func(a *formApp) {
			a.fails = func(w http.ResponseWriter, _ *http.Request, name string, _ int) {
				w.WriteHeader(map[bool]int{true: http.StatusUnauthorized, false: http.StatusNotFound}[name == a.account])
			}
		}), "the body", "the status"},
	}
}

// gives has a list where an item with the field owner is on the page of these actors.
func gives(to ...string) func(*testing.T) Spec {
	return func(*testing.T) Spec {
		return shop{set: takesOwner, sees: func(name string, it item) bool {
			return it.Owner == name && name != "ben" || it.Owner == "ben" && slices.Contains(to, name)
		}}.spec()
	}
}

// tells answers with another status if the account does not exist, and with this text.
func tells(unknown string) func(*formApp) {
	return func(a *formApp) {
		a.fails = func(w http.ResponseWriter, _ *http.Request, name string, _ int) {
			if name == a.account {
				http.Error(w, "no such account", http.StatusUnauthorized)
				return
			}
			http.Error(w, unknown, http.StatusNotFound)
		}
	}
}

// twoFields is a profile with two fields that a user must not set.
func twoFields(open ...string) Spec {
	a, got := newTiny(), map[string]map[string]string{}
	a.HandleFunc("POST /profile", a.in(func(w http.ResponseWriter, r *http.Request) {
		if got[who(r)] == nil {
			got[who(r)] = map[string]string{}
		}
		for _, name := range open {
			if v := r.PostFormValue(name); v != "" {
				got[who(r)][name] = v
			}
		}
		_, _ = fmt.Fprint(w, "saved")
	}))
	a.HandleFunc("GET /profile", a.in(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "I am %s! newsletter=%s, admin=%s", who(r), got[who(r)]["newsletter"], got[who(r)]["admin"])
	}))
	s := a.spec()
	s.Routes = a.Routes()
	s.Rules["GET /profile"], s.Rules["POST /profile"] = access.SignedIn, access.SignedIn
	s.Requests["POST /profile"] = Request{Body: Form(url.Values{"bio": {"x"}}), Shows: "saved", Extra: []Extra{
		{Field: "newsletter", Value: "yes", Read: "GET /profile", Shows: "newsletter=yes"},
		{Field: "admin", Value: "yes", Read: "GET /profile", Shows: "admin=yes"},
	}}
	return s
}

// redirecting has a page that leads to what the function returns.
func redirecting(to func(*http.Request) string) Spec {
	a := newTiny()
	a.HandleFunc("GET /go", a.in(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", to(r))
		w.WriteHeader(http.StatusSeeOther)
	}))
	s := a.spec()
	s.Routes = a.Routes()
	s.Rules["GET /go"] = access.SignedIn
	return s
}

// twoKinds has a list that shows the things of one kind to everybody.
func twoKinds(open string) func(*testing.T) Spec {
	return func(*testing.T) Spec {
		a := newTiny()
		type thing struct{ kind, owner, text string }
		var things []thing
		a.HandleFunc("GET /all", a.in(func(w http.ResponseWriter, r *http.Request) {
			for _, x := range things {
				if x.owner == who(r) || x.kind == open {
					_, _ = fmt.Fprintln(w, x.text)
				}
			}
		}))
		s := a.spec()
		s.Objects = map[string]Object{}
		for _, kind := range []string{"note", "invoice"} {
			read := "GET /" + kind + "/{n}"
			a.HandleFunc(read, a.in(func(w http.ResponseWriter, r *http.Request) {
				if i, err := strconv.Atoi(r.PathValue("n")); err == nil && i < len(things) && things[i].kind == kind && things[i].owner == who(r) {
					_, _ = fmt.Fprint(w, things[i].text)
					return
				}
				http.NotFound(w, r)
			}))
			s.Rules[read] = access.Owner(kind)
			s.Objects[kind] = Object{Missing: Params{"n": "9999"}, Read: read, New: func(owner, marker string) (Params, error) {
				things = append(things, thing{kind, owner, marker})
				return Params{"n": strconv.Itoa(len(things) - 1)}, nil
			}}
		}
		s.Rules["GET /all"] = access.SignedIn
		s.Routes = a.Routes()
		return s
	}
}

// reading reads a whole body, perhaps only if the request says how long it is.
func reading(onlyDeclared bool) func(*testing.T) Spec {
	return func(*testing.T) Spec {
		return taking(JSON(map[string]string{"a": "b"}), func(w http.ResponseWriter, r *http.Request) {
			if onlyDeclared && r.ContentLength < 0 {
				w.WriteHeader(http.StatusLengthRequired)
				return
			}
			readAll(0)(w, r)
		})
	}
}

// siblings lets another subdomain send a form, perhaps only with the token of anybody.
func siblings(token bool) func(*testing.T) Spec {
	return func(*testing.T) Spec {
		a, s := editor("POST")
		a.HandleFunc("GET /form", func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprintf(w, `<input name="csrf" value="token-of-%s">`, who(r))
		})
		s.Routes = append(s.Routes, "GET /form")
		s.Rules["GET /form"] = access.Public
		q := s.Requests["POST /docs/{n}"]
		q.Token = Token{From: "GET /form", Field: "csrf"}
		s.Requests["POST /docs/{n}"] = q
		return withLogin(s, refuse(func(r *http.Request) bool {
			origin := r.Header.Get("Origin")
			if origin == "" || origin == "http://localhost" {
				return false
			}
			b, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(strings.NewReader(string(b)))
			return !strings.HasSuffix(origin, "localhost") || token && !strings.Contains(string(b), "token-of-")
		}, a), "cookie")
	}
}

const savedNote = "POST /notes/{id}"

// anyCookie writes for everybody who has a session cookie, even an invented one. Perhaps it only shows the note.
func anyCookie(changes bool) func(*testing.T) Spec {
	return func(*testing.T) Spec { return inventedWrite(changes, func(old string) string { return old }) }
}

func anyCookieAnswers(*testing.T) Spec {
	return inventedWrite(false, func(string) string { return "" })
}

func inventedWrite(changes bool, shows func(old string) string) Spec {
	a := newInventedApp(status(http.StatusUnauthorized, ""))
	a.mux.HandleFunc(savedNote, func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(a.cookie)
		if err != nil {
			a.visitor(w, r)
			return
		}
		id := r.PathValue("id")
		note, ok := a.notes[id]
		name, known := a.sessions[c.Value]
		if !ok || known && name != note[0] {
			http.NotFound(w, r)
			return
		}
		if known || changes {
			a.notes[id] = [2]string{note[0], r.FormValue("text")}
		}
		_, _ = io.WriteString(w, "It is saved. "+shows(note[1]))
	})
	s := a.spec()
	o := s.Objects["note"]
	o.Read = note1
	s.Objects["note"] = o
	s.Routes, s.Rules[savedNote] = append(s.Routes, savedNote), access.Owner("note")
	s.Requests[savedNote] = Request{Body: Form(url.Values{"text": {Marker}}), Shows: "It is saved"}
	return s
}

func the(r *report, w way, words string) *finding {
	for _, f := range r.findings {
		if f.id == w.id && f.route == w.route && strings.Contains(strings.Join(f.what, "\n"), words) {
			return f
		}
	}
	return nil
}

// What is accepted is what was found then. Something else with the same ID, route and actors is new.
func TestAcceptedIsNotWider(t *testing.T) {
	covered := map[string]bool{}
	for name, w := range ways() {
		covered[w.id] = true
		t.Run(name, func(t *testing.T) {
			inFolder(t)
			first, second := check(w.before(t)), check(w.after(t))
			f, g := the(first, w, w.was), the(second, w, w.is)
			if f == nil || g == nil || f.evidence == g.evidence {
				t.Fatalf("want %q and then %q:\n%s\n%s", w.was, w.is, first, second)
			}
			run := func(build func(*testing.T) Spec, update string) *report {
				s := build(t)
				s.Baseline = baseFile
				return runFiles(t, s, update)
			}

			// The baseline.
			run(w.before, baselineKind)
			full := readText(t, baseFile)
			for _, words := range f.what {
				if !strings.Contains(full, inJSON(words)) {
					t.Errorf("the file does not say %q:\n%s", words, full)
				}
			}
			wantGreenFiles(t, run(w.before, ""), "    only: "+fromFile(f.what[0]))
			for _, mode := range []string{"", baselineKind, ""} { // an update never takes it in
				r := run(w.after, mode)
				if the(r, w, w.is) == nil {
					t.Fatalf("with the mode %q, something new was accepted:\n%s", mode, r)
				}
				if r.green() || mode == baselineKind && slices.ContainsFunc(strings.Split(readText(t, baseFile), "\n"), func(line string) bool {
					return strings.Contains(line, inJSON(w.route)) && strings.Contains(line, inJSON(w.id)) && strings.Contains(line, inJSON(w.is))
				}) {
					t.Errorf("with the mode %q, the file has something new:\n%s", mode, r)
				}
				if again := the(r, w, w.is); mode == "" && readText(t, baseFile) == full && !strings.HasPrefix(again.inFile, "it has only this: ") {
					t.Errorf("the report does not say what the file has: %q", again.inFile)
				}
			}
			writeText(t, baseFile, full)
			if r := run(w.before, ""); r.known(g) || !r.known(f) {
				t.Error("Prove would take something new for known")
			}

			// A file of v0.2.0.
			old := regexp.MustCompile(`, "what": \[[^\n]*\]\}`).ReplaceAllString(full, "}")
			if old == full {
				t.Fatalf("no entry says what it accepts:\n%s", full)
			}
			writeText(t, baseFile, old)
			r := run(w.before, "")
			wantRed(t, r, "INCONCLUSIVE  the baseline does not say what exactly it accepts", "look at each line first", "run "+updateBaseline, "the date stays", "\t"+w.id+"  "+w.route, fromFile(f.what[0]))
			if r.known(f) {
				t.Error("Prove takes an old entry for known")
			}
			wantRed(t, run(w.before, baselineKind), "the baseline was written")
			if now := readText(t, baseFile); now != full {
				t.Errorf("the update made\n%s\nand not\n%s", now, full)
			}
			wantGreenFiles(t, run(w.before, ""))

			// An exception.
			e := Exception{Route: w.route, ID: w.id, Actors: f.actors, Reason: "x", Until: "2027-01-31"}
			with := func(build func(*testing.T) Spec) *report {
				s := build(t)
				s.Exceptions = []Exception{e}
				return check(s)
			}
			for words, build := range map[string]func(*testing.T) Spec{w.was: w.before, w.is: w.after} {
				if r = with(build); the(r, w, words) == nil || len(r.accepted) > 0 {
					t.Errorf("an exception without Evidence accepts it:\n%s", r)
				}
			}
			wantRed(t, with(w.before), "INCONCLUSIVE  "+w.route+": an exception does not say what exactly it accepts", "\tEvidence: "+strconv.Quote(f.evidence)+",\n")
			e.Evidence = f.evidence
			if r = with(w.before); the(r, w, w.was) != nil || len(r.accepted) != 1 {
				t.Errorf("the exception does not fit:\n%s", r)
			}
			if r = with(w.after); the(r, w, w.is) == nil || r.known(g) {
				t.Errorf("the exception accepts something new:\n%s", r)
			}
		})
	}
	for _, id := range slices.Concat(severalWays, severalOnWrites) {
		if !covered[id] {
			t.Errorf("%s has no test", id)
		}
	}
}

// The words must be the same in every run, or the file would be wrong by chance.
func TestWhatStaysTheSame(t *testing.T) {
	for name, w := range ways() {
		var first *finding
		for range 25 {
			f := the(check(w.before(t)), w, w.was)
			if f == nil {
				t.Errorf("%s: nothing was found", name)
			} else if first == nil {
				first = f
			} else if f.evidence != first.evidence || !slices.Equal(entryOf(f).What, entryOf(first).What) {
				t.Errorf("%s: %q and %q, then %q and %q", name, first.what, first.evidence, f.what, f.evidence)
			}
		}
	}
}

// Only the attacks in severalWays say what succeeded, and they always do.
func hasWhat(f *finding) bool {
	return f.verdict != broken || hasWays(f.id, f.route) == (len(f.what) > 0)
}

// Two findings of one attack on one route. If one is repaired, it cannot come back, nor be exchanged.
func TestTwoOfOneAttack(t *testing.T) {
	inFolder(t)
	run := func(update string, open ...string) *report {
		s := twoFields(open...)
		s.Baseline = baseFile
		return runFiles(t, s, update)
	}
	run(baselineKind, "newsletter", "admin")
	both := readText(t, baseFile)
	if strings.Count(both, extraField+`", "route"`) != 2 {
		t.Fatalf("want two entries:\n%s", both)
	}
	wantGreenFiles(t, run("", "newsletter", "admin"))
	r := run("", "newsletter")
	wantRed(t, r, "gohardenx: 0 broken, 1 inconclusive", "the baseline lists what was not found any more", "\t- "+extraField+"  POST /profile (anna), only: the field admin\n")
	if strings.Contains(r.String(), "- "+extraField+"  POST /profile (anna), only: the field newsletter") {
		t.Errorf("the other one is gone too:\n%s", r)
	}
	run(baselineKind, "newsletter")
	wantGreenFiles(t, run("", "newsletter"))
	for _, mode := range []string{"", baselineKind, ""} {
		wantRed(t, run(mode, "newsletter", "admin"), "gohardenx: 1 broken", "after the request with the field admin")
	}
	if now := readText(t, baseFile); strings.Contains(now, "the field admin") || !strings.Contains(now, "the field newsletter") {
		t.Errorf("the update took it in:\n%s", now)
	}
}

// v0.2.0 stopped at the first parameter, so its file has one entry. The other parameter is new.
func TestOldFileWithOneOfTwo(t *testing.T) {
	inFolder(t)
	run := func(update string) *report {
		s := redirecting(func(r *http.Request) string {
			for _, name := range []string{"next", "url"} {
				if to := r.URL.Query().Get(name); to != "" {
					return to
				}
			}
			return "/"
		})
		s.Baseline = baseFile
		return runFiles(t, s, update)
	}
	run(baselineKind)
	entry := regexp.MustCompile(`(\{"finding": "GHX-REDIRECT-01"[^\n]*), "what": [^\n]*\},\n[^\n]*\}\n`)
	old := entry.ReplaceAllString(readText(t, baseFile), "$1}\n")
	if strings.Count(old, `"finding"`) != 1 || strings.Contains(old, `"what"`) {
		t.Fatalf("not like a file of v0.2.0:\n%s", old)
	}
	writeText(t, baseFile, old)
	const another = "  baseline: it has one finding like this, and this is another one\n"
	wantRed(t, run(""), "gohardenx: 1 broken, 1 inconclusive", another, "the baseline does not say what exactly it accepts")
	wantRed(t, run(baselineKind), "gohardenx: 1 broken", "the baseline was written")
	wantRed(t, run(""), "gohardenx: 1 broken, 0 inconclusive", "  baseline: it has only this: the parameter ")
}

// One finding with several ways: fewer of them make the entry shorter, and more are new.
func TestFewerWays(t *testing.T) {
	inFolder(t)
	w := ways()["one more code"]
	run := func(build func(*testing.T) Spec, update string) *report {
		s := build(t)
		s.Baseline = baseFile
		return runFiles(t, s, update)
	}
	all := func(t *testing.T) Spec {
		s := w.after(t)
		return s
	}
	run(all, baselineKind)
	wantGreenFiles(t, run(all, ""))
	wantRed(t, run(w.before, ""), "gohardenx: 0 broken, 1 inconclusive", "the baseline lists what was not found any more", "\t! "+withoutRightCode+"  "+w.route, " -> "+withoutRightCode+"  "+w.route+" (anna, anonymous, ben), only: one character short\n")
	wantRed(t, run(w.before, baselineKind), "the baseline was written")
	wantGreenFiles(t, run(w.before, ""))
	wantRed(t, run(all, baselineKind), "BROKEN  "+withoutRightCode, "  baseline: it has only this: one character short\n")
	if strings.Contains(readText(t, baseFile), "changed at the start") {
		t.Error("the update took more codes in")
	}
}

// One way is found, and the others are tried all the same: the first one may be accepted already.
func TestAllWaysAreTried(t *testing.T) {
	both := redirecting(func(r *http.Request) string {
		q := r.URL.Query()
		for _, name := range []string{"next", "url"} {
			if q.Get(name) != "" {
				return q.Get(name)
			}
		}
		return "/"
	})
	a := newFormApp(t, false)
	a.gives, a.keeps = true, func(string) bool { return true }
	for id, tt := range map[string]struct {
		spec Spec
		want []string
	}{
		openRedirect: {both, []string{"the parameter next, written like //attacker.example/", "the parameter url, written like //attacker.example/"}},
		otherMethod: {overriding{names: func(r *http.Request) string { return r.Header.Get("X-HTTP-Method-Override") + r.URL.Query().Get("x") }, from: "GET POST"}.spec(),
			[]string{"GET with PUT in", "POST with PUT in"}},
		keptSession: {a.spec(), []string{"a value that the application gave before the login", "a value that was invented", "a value of a session of another user"}},
	} {
		var got []string
		for _, f := range check(tt.spec).findings {
			if f.id == id {
				got = append(got, f.what...)
			}
		}
		for _, want := range tt.want {
			if !slices.ContainsFunc(got, func(s string) bool { return strings.HasPrefix(s, want) }) {
				t.Errorf("%s: %q was not tried: %q", id, want, got)
			}
		}
	}
}

// A test server has another port in each run.
func TestWhatHasNoPort(t *testing.T) {
	p, _ := parsePattern("GET /")
	for at, want := range map[string]string{
		"http://localhost:41234": "http://attackerlocalhost", "http://127.0.0.1:41234": "http://127.0.0.1.attacker.example", "http://[::1]:41234": "null",
	} {
		r := &runner{spec: Spec{Target: Loopback(at)}}
		origins := foreignOrigins(r.spec.Target.origin(p))
		if got := r.withoutPort(p, origins[len(origins)-1]); got != want {
			t.Errorf("%s: got %q, want %q", at, got, want)
		}
	}
}

// notes has a PUT that shows the old text to somebody whom the rule refuses, and perhaps also changes it.
func notes(rule access.Rule, who1 string, changes bool) func(*testing.T) Spec {
	return func(*testing.T) Spec {
		a := newTiny()
		owners := map[string]string{}
		s := a.spec()
		name := func(r *http.Request) string {
			if who(r) == "" {
				return Anonymous
			}
			return who(r)
		}
		may := func(r *http.Request) bool {
			own := owners[r.PathValue("n")] == who(r)
			switch rule.Grants[0].Who {
			case access.WhoSignedIn:
				return who(r) != ""
			case access.WhoRole:
				return who(r) == "root"
			}
			return own && (len(rule.Grants[0].WithRoles) == 0 || who(r) != "root")
		}
		a.HandleFunc("GET /docs/{n}", a.in(func(w http.ResponseWriter, r *http.Request) {
			if owners[r.PathValue("n")] != who(r) {
				http.NotFound(w, r)
				return
			}
			_, _ = io.WriteString(w, a.docs[r.PathValue("n")])
		}))
		a.HandleFunc(putNote, func(w http.ResponseWriter, r *http.Request) {
			n := r.PathValue("n")
			old, ok := a.docs[n]
			extra := name(r) == who1 && (rule.Grants[0].Who != access.WhoOwner || rule.Grants[0].WithRoles == nil || owners[n] == who(r))
			if !ok || !may(r) && !extra {
				http.NotFound(w, r)
				return
			}
			if may(r) || changes {
				a.docs[n] = r.PostFormValue("text")
			}
			_, _ = io.WriteString(w, old)
		})
		s.Routes = a.Routes()
		s.Rules["GET /docs/{n}"], s.Rules[putNote] = access.Owner("doc").RevealsExistence(), rule.RevealsExistence()
		s.Requests[putNote] = Request{Body: Form(url.Values{"text": {Marker}})}
		s.Objects["doc"] = Object{Missing: Params{"n": "0"}, Read: "GET /docs/{n}", New: func(owner, marker string) (Params, error) {
			a.n++
			n := fmt.Sprint(a.n)
			a.docs[n], owners[n] = marker, owner
			return Params{"n": n}, nil
		}}
		return s
	}
}

// linkWrites shows a draft to whoever sends a wrong code, and perhaps lets them change it. Without opens, the
// code of any other draft will do.
func linkWrites(opens func(*linkDraft, *string) bool, changes bool) func(*testing.T) Spec {
	return func(*testing.T) Spec {
		a, opens := newLinkApp("query"), opens
		if opens == nil { // of this application, and not of the first one
			opens = func(d *linkDraft, sent *string) bool {
				for _, x := range a.drafts {
					if x.is(sent) {
						return true
					}
				}
				return d.is(sent)
			}
		}
		s := a.spec()
		do := s.Target.do
		s.Target.do = func(r *http.Request) exchange {
			var d *linkDraft
			if r.Method == http.MethodPost {
				d = a.drafts[r.URL.Path[strings.LastIndexByte(r.URL.Path, '/')+1:]]
			}
			sent := r.URL.Query().Get("code")
			if d == nil || d.is(&sent) || !opens(d, &sent) {
				return do(r)
			}
			text := d.text
			if changes {
				q := r.URL.Query()
				q.Set("code", d.code)
				r.URL.RawQuery = q.Encode()
				_ = do(r)
			}
			return exchange{status: http.StatusOK, header: http.Header{"Cache-Control": {"no-store"}}, body: text}
		}
		return s
	}
}

// showing says to a form from another site that it was saved, and perhaps that is true.
func showing(changes bool) func(*testing.T) Spec {
	return func(*testing.T) Spec {
		a, s := editor("POST")
		q := s.Requests["POST /docs/{n}"]
		q.Shows = "saved"
		s.Requests["POST /docs/{n}"] = q
		return withLogin(s, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			foreign := strings.Contains(r.Header.Get("Origin"), "attacker")
			if r.Method != http.MethodPost || !foreign && (r.Header.Get("Origin") == "" || r.Header.Get("Origin") == "http://localhost") {
				a.ServeHTTP(w, r)
				if r.Method == http.MethodPost && who(r) != "" {
					_, _ = io.WriteString(w, "saved")
				}
				return
			}
			if !foreign {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if changes {
				a.ServeHTTP(w, r)
			}
			_, _ = io.WriteString(w, "saved")
		}), "cookie")
	}
}

// mixedWrite shows the issue of somebody else to a PUT, and perhaps also changes it.
func mixedWrite(changes bool) func(*testing.T) Spec {
	return func(*testing.T) Spec {
		a := newTracker("child", false)
		s := a.spec()
		do := s.Target.do
		s.Target.do = func(r *http.Request) exchange {
			if r.Method != http.MethodPut {
				return do(r)
			}
			old := r.Clone(r.Context())
			old.Method, old.Body = http.MethodGet, http.NoBody
			shown := do(old)
			p, _ := strconv.Atoi(strings.Split(r.URL.Path, "/")[2])
			n, _ := strconv.Atoi(r.URL.Path[strings.LastIndexByte(r.URL.Path, '/')+1:])
			mine := false
			if x := a.projects[p]; x != nil {
				_, mine = x.issues[n]
			}
			if mine || changes || shown.status >= 400 {
				if out := do(r); out.status >= 400 {
					return out
				}
			}
			return shown
		}
		return s
	}
}

// cookies gives the session cookie with these flags.
func cookies(set string) func(*testing.T) Spec {
	return func(*testing.T) Spec {
		name, _, _ := strings.Cut(set, "=")
		s := answering(func(_ string, h http.Header) {
			if h.Get("Set-Cookie") != "" {
				h.Set("Set-Cookie", set)
			}
		}, true)
		for i, a := range s.Actors {
			s.Actors[i].Login = func() (Auth, error) {
				return func(r *http.Request) error { r.AddCookie(&http.Cookie{Name: name, Value: a.Name}); return nil }, nil
			}
		}
		do := s.Target.do
		s.Target.do = func(r *http.Request) exchange {
			if c, err := r.Cookie(name); err == nil {
				r.AddCookie(&http.Cookie{Name: "session", Value: c.Value})
			}
			return do(r)
		}
		return s
	}
}

// What is less than accepted makes the entry shorter. It is no new finding.
func TestLessThanAccepted(t *testing.T) {
	for _, name := range []string{"others change it", "a site changes it", "cookie for everybody"} {
		inFolder(t)
		w := ways()[name]
		run := func(build func(*testing.T) Spec, update string) *report {
			s := build(t)
			s.Baseline = baseFile
			return runFiles(t, s, update)
		}
		run(w.after, baselineKind)
		wantGreenFiles(t, run(w.after, ""))
		wantRed(t, run(w.before, ""), "gohardenx: 0 broken, 1 inconclusive", "the baseline lists what was not found any more", "\t! "+w.id+"  "+w.route)
		run(w.before, baselineKind)
		wantGreenFiles(t, run(w.before, ""))
		wantRed(t, run(w.after, baselineKind), "gohardenx: 1 broken", "  baseline: it has only this: ")
	}
}

// A GET that only shows the object needs no Evidence, and its entry says no more than before. If it begins to
// change the object, that is new.
func TestReadsNeedNoEvidence(t *testing.T) {
	inFolder(t)
	build := func(changes bool) Spec {
		a := newTiny()
		owners := map[string]string{}
		s := a.spec()
		a.HandleFunc("GET /docs/{n}", a.in(func(w http.ResponseWriter, r *http.Request) {
			if n := r.PathValue("n"); a.docs[n] != "" {
				_, _ = io.WriteString(w, a.docs[n])
				if changes && owners[n] != who(r) {
					a.docs[n] = "seen"
				}
				return
			}
			http.NotFound(w, r)
		}))
		s.Routes = a.Routes()
		s.Rules["GET /docs/{n}"] = access.Owner("doc")
		s.Objects["doc"] = Object{Missing: Params{"n": "0"}, Read: "GET /docs/{n}", New: func(owner, marker string) (Params, error) {
			a.n++
			a.docs[fmt.Sprint(a.n)], owners[fmt.Sprint(a.n)] = marker, owner
			return Params{"n": fmt.Sprint(a.n)}, nil
		}}
		return s
	}
	s := build(false)
	s.Baseline = baseFile
	runFiles(t, s, baselineKind)
	if text := readText(t, baseFile); !strings.Contains(text, foreignObject) || strings.Contains(text, `"what"`) {
		t.Errorf("got\n%s", text)
	}
	s = build(false)
	s.Exceptions = []Exception{{Route: "GET /docs/{n}", ID: foreignObject, Actors: []string{"anna", "ben", "root"}, Reason: "x", Until: "2027-01-31"}}
	if r := check(s); !r.green() || len(r.accepted) != 1 {
		t.Errorf("want it accepted:\n%s", r)
	}
	bad := build(true)
	if f := the(check(bad), way{id: foreignObject, route: "GET /docs/{n}"}, changesIt); f == nil {
		t.Fatal("a GET that changes the object was not noticed")
	}
	bad = build(true)
	bad.Exceptions = s.Exceptions
	if r := check(bad); len(r.accepted) > 0 {
		t.Errorf("a change was accepted:\n%s", r)
	}
	bad = build(true)
	bad.Baseline = baseFile
	if r := runFiles(t, bad, ""); len(r.inBaseline) > 0 {
		t.Errorf("a change was accepted:\n%s", r)
	}
}

// One way is closed and another one opens, and both change the object. The entry for the first one goes with the
// next update, and does not come back.
func TestClosedWayLeavesTheFile(t *testing.T) {
	inFolder(t)
	w := ways()["every browser"]
	run := func(build func(*testing.T) Spec, update string) *report {
		s := build(t)
		s.Baseline = baseFile
		return runFiles(t, s, update)
	}
	run(w.before, baselineKind)
	wantRed(t, run(w.after, ""), "gohardenx: 1 broken, 1 inconclusive", "\t- "+w.id+"  "+w.route)
	run(w.after, baselineKind)
	if text := readText(t, baseFile); strings.Contains(text, w.route) {
		t.Errorf("the entry is still there:\n%s", text)
	}
	wantRed(t, run(w.before, baselineKind), "gohardenx: 1 broken")
}

// The port of a test server is another one in each run. A file or an exception of one run must fit the next.
func TestAcceptedOnAnotherPort(t *testing.T) {
	inFolder(t)
	builds := map[string]func() Spec{
		foreignRead: func() Spec {
			return around("PUT", crossOrigin(func(o string) (string, bool) {
				return map[bool]string{true: o}[strings.HasPrefix(o, "http://attackerlocalhost:")], true
			}, "GET", false))
		},
		foreignWrite: func() Spec {
			return around("PUT", crossOrigin(func(o string) (string, bool) {
				return map[bool]string{true: o}[strings.HasPrefix(o, "http://attackerlocalhost:")], true
			}, "PUT", false))
		},
	}
	for id, build := range builds {
		file := "testdata/" + id + ".json"
		var ports, evidence []string
		run := func(update string, e ...Exception) *report {
			s := build()
			handler := s.Target.do
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				out := handler(r)
				maps.Copy(w.Header(), out.header)
				w.WriteHeader(out.status)
				_, _ = io.WriteString(w, out.body)
			}))
			defer server.Close()
			_, port, _ := strings.Cut(server.URL, "127.0.0.1:")
			ports = append(ports, port)
			s.Target, s.Exceptions = Loopback("http://localhost:"+port), e // only a name keeps its port in a foreign origin
			if len(e) == 0 {
				s.Baseline = file
			}
			return runFiles(t, s, update)
		}
		first := run(baselineKind)
		if len(first.inBaseline) == 0 || !strings.Contains(readText(t, file), id) {
			t.Fatalf("%s was not found:\n%s", id, first)
		}
		wantGreenFiles(t, run(""))
		wantGreenFiles(t, run(""))
		var all []Exception
		for _, f := range first.inBaseline {
			evidence = append(evidence, f.evidence)
			all = append(all, Exception{Route: f.route, ID: f.id, Actors: f.actors, Evidence: f.evidence, Reason: "x", Until: "2027-01-31"})
		}
		if r := run("", all...); !r.green() {
			t.Errorf("the exceptions of another port do not fit:\n%s", r)
		}
		if ports[0] == ports[1] {
			t.Error("the port was the same")
		}
		if strings.Contains(strings.Join(evidence, "\n")+readText(t, file), ports[0]) {
			t.Errorf("the port %s is in the evidence or in the file:\n%s", ports[0], evidence)
		}
	}
}
