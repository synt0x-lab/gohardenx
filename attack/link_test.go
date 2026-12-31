package attack

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"maps"
	mathrand "math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/route"
)

// linkApp has drafts that whoever knows their code may read and change.
type linkApp struct {
	mu     sync.Mutex
	drafts map[string]*linkDraft
	n      int

	where string // the code: query, header, path, or alone (in the path, without an ID)
	make  func(n int) string
	// opens decides about a code that was sent. sent is nil if there was none.
	opens func(d *linkDraft, sent *string) bool
	// free says who needs no code.
	free func(who string, d *linkDraft) bool
	// refuse answers a wrong code. d is nil if there is no such draft.
	refuse func(w http.ResponseWriter, r *http.Request, d *linkDraft)
	page   func(w http.ResponseWriter, who string, d *linkDraft)
	form   func(w http.ResponseWriter, d *linkDraft) // the answer to a write
	header func(h http.Header, r *http.Request)
	guard  func(r *http.Request) bool // against CSRF
	once   bool                       // a code works once
	rule   access.Rule

	sent []string
}

type linkDraft struct{ id, owner, text, code string }

const linkMissing = "999999"

func hexCode(int) string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (d *linkDraft) is(sent *string) bool { return sent != nil && *sent == d.code }

func whoIs(r *http.Request) string {
	if c, err := r.Cookie("session"); err == nil {
		return knownUser(c.Value)
	}
	return ""
}

// knownUser returns the name if a user of the tests has it, and "" for an invented session.
func knownUser(name string) string {
	if slices.Contains([]string{"anna", "ben", "root"}, name) {
		return name
	}
	return ""
}

func newLinkApp(where string, change ...func(*linkApp)) *linkApp {
	a := &linkApp{
		drafts: map[string]*linkDraft{}, where: where, make: hexCode, opens: (*linkDraft).is,
		free:   func(string, *linkDraft) bool { return false },
		refuse: func(w http.ResponseWriter, r *http.Request, _ *linkDraft) { http.NotFound(w, r) },
		page:   func(w http.ResponseWriter, _ string, d *linkDraft) { _, _ = io.WriteString(w, "<h1>Draft</h1>"+d.text) },
		form:   func(w http.ResponseWriter, _ *linkDraft) { w.WriteHeader(http.StatusNoContent) },
		header: func(h http.Header, _ *http.Request) { h.Set("Cache-Control", "no-store") },
		guard:  func(r *http.Request) bool { return r.Header.Get("Sec-Fetch-Site") == "same-origin" },
		rule:   access.Link("draft", "code"),
	}
	for _, f := range change {
		f(a)
	}
	return a
}

// ownerToo lets the owner in without a code.
func ownerToo(a *linkApp) {
	a.free = func(who string, d *linkDraft) bool { return who == d.owner }
	a.rule = access.AnyOf(access.Owner("draft"), access.Link("draft", "code"))
}

func (a *linkApp) path() string {
	return map[string]string{"path": "/drafts/{id}/{code}", "alone": "/i/{code}"}[a.where] + map[bool]string{true: "/drafts/{id}"}[a.where == "query" || a.where == "header"]
}

func (a *linkApp) read() string  { return "GET " + a.path() }
func (a *linkApp) write() string { return "POST " + a.path() }

func (a *linkApp) find(w http.ResponseWriter, r *http.Request, value func(string) string) *linkDraft {
	var sent *string
	switch a.where {
	case "query":
		if q := r.URL.Query(); q.Has("code") {
			v := q.Get("code")
			sent = &v
		}
	case "header":
		if v, ok := r.Header["X-Code"]; ok {
			sent = &v[0]
		}
	default:
		v := value("code")
		sent = &v
	}
	if sent != nil {
		a.sent = append(a.sent, *sent)
	}
	var d *linkDraft
	if a.where == "alone" {
		for n := a.n; n > 0 && d == nil; n-- { // the newest one first
			if x := a.drafts[fmt.Sprint(n)]; x.code != "" && a.opens(x, sent) {
				d = x
			}
		}
	} else if x := a.drafts[value("id")]; x != nil && (a.opens(x, sent) || a.free(whoIs(r), x)) {
		d = x
	}
	if d == nil {
		a.refuse(w, r, a.drafts[value("id")])
		return nil
	}
	if a.once && d.is(sent) {
		d.code = ""
	}
	return d
}

func (a *linkApp) serve(show, change func(http.ResponseWriter, *http.Request, func(string) string)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.header(w.Header(), r)
		if r.Method == http.MethodPost {
			change(w, r, r.PathValue)
			return
		}
		show(w, r, r.PathValue)
	})
}

func (a *linkApp) show(w http.ResponseWriter, r *http.Request, value func(string) string) {
	if d := a.find(w, r, value); d != nil {
		a.page(w, whoIs(r), d)
	}
}

func (a *linkApp) change(w http.ResponseWriter, r *http.Request, value func(string) string) {
	if whoIs(r) != "" && !a.guard(r) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if d := a.find(w, r, value); d != nil {
		d.text = r.FormValue("text")
		a.form(w, d)
	}
}

func (a *linkApp) mux() *route.Mux {
	m := &route.Mux{}
	h := a.serve(a.show, a.change)
	m.Handle(a.read(), h)
	m.Handle(a.write(), h)
	m.HandleFunc("GET /me", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if whoIs(r) == "" {
			http.Redirect(w, r, "/login?next="+r.URL.Path, http.StatusSeeOther)
			return
		}
		_, _ = io.WriteString(w, "I am "+whoIs(r)+"!")
	})
	m.HandleFunc("GET /mine/{id}", func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		defer a.mu.Unlock()
		w.Header().Set("Cache-Control", "no-store")
		d := a.drafts[r.PathValue("id")]
		if d == nil || d.owner != whoIs(r) {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, d.text)
	})
	return m
}

func (a *linkApp) spec() Spec {
	m := a.mux()
	s := Spec{
		SkipChecks: map[string]string{Headers: "not what these tests are about", Cookies: "same"},
		Target:     Handler(m), Routes: m.Routes(), LoginCheck: "GET /me",
		Rules: access.Rules{"GET /me": access.SignedIn, "GET /mine/{id}": access.Owner("draft"), a.read(): a.rule, a.write(): a.rule},
		Requests: map[string]Request{
			a.read():  a.request(Request{}),
			a.write(): a.request(Request{Body: Body{ContentType: formType, Data: "text=" + Marker}}),
		},
		Objects: map[string]Object{"draft": {New: a.create, Missing: Params{"id": linkMissing}, Read: "GET /mine/{id}"}},
	}
	for _, name := range []string{"anna", "ben"} {
		s.Actors = append(s.Actors, Actor{Name: name, Sees: "I am " + name + "!", Login: func() (Auth, error) {
			return func(r *http.Request) error { r.AddCookie(&http.Cookie{Name: "session", Value: name}); return nil }, nil
		}})
	}
	return s
}

func (a *linkApp) request(q Request) Request {
	switch a.where {
	case "query":
		q.Query = map[string]string{"code": "{code}"}
	case "header":
		q.Header = map[string]string{"X-Code": "{code}"}
	}
	return q
}

func (a *linkApp) create(owner, marker string) (Params, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.n++
	d := &linkDraft{id: fmt.Sprint(a.n), owner: owner, text: marker}
	if a.make != nil {
		d.code = a.make(a.n)
	} else {
		d.code = marker + "x"
	}
	a.drafts[d.id] = d
	a.sent = append(a.sent, d.code)
	return Params{"id": d.id, "code": d.code}, nil
}

// noCodes fails if the report shows a code, right or wrong.
func (a *linkApp) noCodes(t *testing.T, texts ...string) {
	t.Helper()
	for _, text := range texts {
		for _, c := range a.sent {
			if len(c) > 5 && (strings.Contains(text, c) || strings.Contains(text, c[:6])) {
				t.Fatalf("a code is there:\n%s", text)
			}
		}
	}
}

// only returns the findings on one route, and fails if there are others.
func (a *linkApp) onlyOn(t *testing.T, r *report, routes ...string) []string {
	t.Helper()
	a.noCodes(t, r.String())
	var out []string
	for _, f := range r.findings {
		if !slices.Contains(routes, f.route) {
			t.Errorf("a finding elsewhere:\n%s", r)
		}
		out = append(out, strings.TrimSpace(string(f.verdict)+" "+f.id))
	}
	return out
}

func wantLinks(t *testing.T, a *linkApp, s Spec, want ...string) *report {
	t.Helper()
	r := check(s)
	if got := a.onlyOn(t, r, a.read(), a.write()); !slices.Equal(got, want) {
		t.Errorf("found %q, want %q:\n%s", got, want, r)
	}
	return r
}

func TestLinkHolds(t *testing.T) {
	inText := func(a *linkApp) { // 200 for everything, as many applications do
		a.refuse = func(w http.ResponseWriter, _ *http.Request, _ *linkDraft) {
			_, _ = io.WriteString(w, "This link does not work.")
		}
	}
	for _, where := range []string{"query", "header", "path", "alone"} {
		for name, change := range map[string]func(*linkApp){
			"only the code": func(*linkApp) {}, "the owner too": ownerToo,
			"once":                func(a *linkApp) { a.once = true },
			"the owner too, once": func(a *linkApp) { ownerToo(a); a.once = true },
			"200 and a text":      inText,
			"the owner too, 200":  func(a *linkApp) { ownerToo(a); inText(a) },
			"the text repeats the code": func(a *linkApp) {
				a.refuse = func(w http.ResponseWriter, r *http.Request, _ *linkDraft) {
					w.WriteHeader(http.StatusNotFound)
					_, _ = fmt.Fprintf(w, "%s?%s %s is wrong", r.URL.Path, r.URL.RawQuery, r.Header.Get("X-Code"))
				}
				a.make = nil // the marker, and something that can be cut
			},
			"to the login page": func(a *linkApp) {
				a.refuse = func(w http.ResponseWriter, r *http.Request, _ *linkDraft) {
					http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
				}
			},
			"upper and lower case do not matter": func(a *linkApp) {
				a.opens = func(d *linkDraft, sent *string) bool { return sent != nil && strings.EqualFold(*sent, d.code) }
			},
			"four digits": func(a *linkApp) { a.make = func(n int) string { return fmt.Sprintf("%04d", 3*n+1000) } },
			"numbers that grow": func(a *linkApp) {
				a.make = func(n int) string { return fmt.Sprint(n + 95) }
				a.opens = func(d *linkDraft, sent *string) bool {
					var n, want int
					if sent == nil {
						return false
					}
					_, err := fmt.Sscan(*sent, &n)
					_, _ = fmt.Sscan(d.code, &want)
					return err == nil && n == want
				}
			},
			"base64, read leniently": func(a *linkApp) {
				a.make = func(int) string { return base64.RawURLEncoding.EncodeToString([]byte(newMarker()[5:21])) }
				a.opens = func(d *linkDraft, sent *string) bool {
					if sent == nil {
						return false
					}
					got, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(*sent, "="))
					want, _ := base64.RawURLEncoding.DecodeString(d.code)
					return err == nil && string(got) == string(want)
				}
			},
			"base64 with an end": func(a *linkApp) {
				a.make = func(int) string { return base64.URLEncoding.EncodeToString([]byte(newMarker()[5:21])) }
				a.opens = func(d *linkDraft, sent *string) bool {
					return sent != nil && strings.TrimRight(*sent, "=") == strings.TrimRight(d.code, "=")
				}
			},
			"base32 in groups": func(a *linkApp) {
				plain := strings.NewReplacer("-", "", " ", "", "!", "")
				a.make = func(int) string {
					c := base32.StdEncoding.EncodeToString([]byte(newMarker()[5:15]))
					return c[:4] + "-" + c[4:8] + "-" + c[8:12] + "-" + c[12:16]
				}
				a.opens = func(d *linkDraft, sent *string) bool {
					return sent != nil && plain.Replace(strings.ToUpper(*sent)) == plain.Replace(d.code)
				}
			},
			"signs that an address must escape": func(a *linkApp) {
				a.make = func(n int) string { return hexCode(n)[:20] + "+&=%25 ä" + hexCode(n)[:8] }
			},
			"the beginning is no secret": func(a *linkApp) {
				a.make = func(n int) string { return "draft_" + hexCode(n) }
				a.opens = func(d *linkDraft, sent *string) bool {
					return sent != nil && len(*sent) > 6 && (*sent)[6:] == d.code[6:]
				}
			},
		} {
			t.Run(where+", "+name, func(t *testing.T) {
				a := newLinkApp(where, change)
				if where == "alone" {
					a.free = func(string, *linkDraft) bool { return false }
				}
				wantLinks(t, a, a.spec())
			})
		}
	}
}

// linkFaults are ways to check a code badly, and the wrong codes that then open a draft.
var linkFaults = map[string]struct {
	opens func(d *linkDraft, sent *string) bool
	codes []wrongCode
}{
	"what cannot be read opens it": {func(d *linkDraft, sent *string) bool {
		if sent == nil || *sent == "" {
			return false
		}
		got, err := hex.DecodeString(*sent)
		return err != nil || hex.EncodeToString(got) == d.code
	}, []wrongCode{invalidCode, shortCode, firstOfCode}},
	"none is needed":       {func(d *linkDraft, sent *string) bool { return sent == nil || *sent == d.code }, []wrongCode{noCode}},
	"an empty one will do": {func(d *linkDraft, sent *string) bool { return sent != nil && (*sent == "" || *sent == d.code) }, []wrongCode{emptyCode}},
	"only the beginning": {func(d *linkDraft, sent *string) bool {
		return sent != nil && len(*sent) >= 8 && (*sent)[:8] == d.code[:8]
	},
		[]wrongCode{garbledMiddle, invalidCode, halfCode, shortCode}},
	"only the end": {func(d *linkDraft, sent *string) bool { return sent != nil && strings.HasSuffix(*sent, d.code[56:]) },
		[]wrongCode{garbledStart, garbledMiddle, invalidCode}},
	"a part is enough": {func(d *linkDraft, sent *string) bool {
		return sent != nil && *sent != "" && strings.HasPrefix(d.code, *sent)
	},
		[]wrongCode{halfCode, shortCode, firstOfCode}},
	"anything will do": {func(_ *linkDraft, sent *string) bool { return sent != nil && *sent != "" },
		[]wrongCode{garbledStart, garbledMiddle, invalidCode, halfCode, shortCode, firstOfCode}},
}

// All drafts of a user have one code, and the page is right to open each of them with it.
func TestLinkSharedByAUser(t *testing.T) {
	const line = "All objects of one user have the same code here"
	for _, where := range []string{"query", "header", "path"} {
		for _, owner := range []bool{false, true} {
			for name, tt := range map[string]struct {
				change func(*linkApp)
				want   []string
			}{
				"fine":            {func(*linkApp) {}, nil},
				"every live code": {liveCode, []string{"BROKEN " + foreignCode, "BROKEN " + foreignCode}},
			} {
				t.Run(fmt.Sprint(where, ", ", owner, ", ", name), func(t *testing.T) {
					a := newLinkApp(where, tt.change)
					if owner {
						ownerToo(a)
					}
					s, codes := a.spec(), map[string]string{}
					o := s.Objects["draft"]
					o.New = func(owner, marker string) (Params, error) {
						if codes[owner] == "" {
							codes[owner] = hexCode(0)
						}
						a.make = func(int) string { return codes[owner] }
						return a.create(owner, marker)
					}
					s.Objects["draft"] = o
					r := wantLinks(t, a, s, tt.want...)
					if !slices.Equal(r.linkShared, []string{a.read(), a.write()}) || !strings.Contains(r.String(), line) {
						t.Errorf("no line about it:\n%s", r)
					}
				})
			}
		}
	}
	a := newLinkApp("query")
	if r := wantLinks(t, a, a.spec()); len(r.linkShared) > 0 {
		t.Errorf("a needless line:\n%s", r)
	}
}

// The code has a date in front of its signature, and the signature does not cover it. That is found
// whether or not all codes have the same date.
func TestLinkWithADate(t *testing.T) {
	// Made here, so that no scanner takes them for a real token.
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256"}`))
	content := base64.RawURLEncoding.EncodeToString([]byte(`{"exp":1767225600}`))
	for name, tt := range map[string]struct {
		date  func(n int) string
		fixed string // in the report
	}{
		"another one each time": {func(n int) string { return fmt.Sprint(1767225600+n) + "." }, ""},
		"the same":              {func(int) string { return "1767225600." }, ""},
		"after a version":       {func(int) string { return "v1.1767225600." }, "3 characters"},
		"in hexadecimal":        {func(int) string { return "6955b900." }, ""},
		"after a header":        {func(int) string { return header + "." + content + "." }, "21 characters"},
	} {
		for _, covered := range []bool{false, true} {
			t.Run(fmt.Sprint(name, ", ", covered), func(t *testing.T) {
				a := newLinkApp("query")
				a.make = func(n int) string { return tt.date(n) + hexCode(n) }
				want := []string{}
				if !covered {
					want = []string{"BROKEN " + withoutRightCode, "BROKEN " + withoutRightCode}
					a.opens = func(d *linkDraft, sent *string) bool {
						if sent == nil {
							return false
						}
						i, j := strings.LastIndex(*sent, "."), strings.LastIndex(d.code, ".")
						return i > 0 && (*sent)[i:] == d.code[j:]
					}
				}
				r := check(a.spec())
				a.noCodes(t, r.String())
				var got []string
				for _, f := range r.findings {
					got = append(got, strings.TrimSpace(string(f.verdict)+" "+f.id))
				}
				if !slices.Equal(got, want) {
					t.Errorf("found %q, want %q:\n%s", got, want, r)
				}
				for _, f := range r.findings {
					if !strings.Contains(f.evidence, string(garbledStart)) {
						t.Errorf("the date was not changed: %s", f.evidence)
					}
				}
				lines := []string(nil)
				if tt.fixed != "" {
					lines = []string{a.read() + ": the first " + tt.fixed, a.write() + ": the first " + tt.fixed}
				}
				if !slices.Equal(r.linkFixed, lines) || (len(lines) > 0) != strings.Contains(r.String(), "Not tried whether another one\nis accepted there") {
					t.Errorf("lines %q, want %q", r.linkFixed, lines)
				}
			})
		}
	}
}

func TestFixedPart(t *testing.T) {
	for first, want := range map[string]int{
		"inv_": 4, "INV-": 4, "v1.": 3, "sk_live_": 8, "v12:": 4, "-": 1, "--": 2, "confirmation_": 13, "eyJhbGciOiJub25lIn0.": 20,
		"": 0, "1767225600.": 0, "2.": 0, "v123.": 0, "6955b900-": 0, "Inv_": 0, "MTc2N.": 0, "confirmations_": 0, "inv": 0,
		"v1.1767225600.": 3, "v1.eyJhbGciOiJub25lIn0.": 3, "inv_2026-": 4, "1767225600.inv_": 0,
	} {
		if got := fixedPart([]string{first + "Xa", first + "Yb"}); got != want {
			t.Errorf("%q: %d characters are fixed, want %d", first, got, want)
		}
	}
	if got := fixedPart([]string{"inv_a"}); got != 0 {
		t.Errorf("one code says nothing, but %d characters are fixed", got)
	}
}

// Each wrong code that was refused is a check in the first line of the report.
func TestLinkCountsChecks(t *testing.T) {
	a := newLinkApp("query")
	want := check(a.spec()).heldOn[a.read()]
	a = newLinkApp("query")
	a.opens = func(*linkDraft, *string) bool { return true }
	open := check(a.spec()).heldOn[a.read()]
	// Three users, each with no code and eight wrong ones.
	if want-open != 3*9 {
		t.Errorf("%d checks held, and %d if every code is good", want, open)
	}
}

// inOrder is written out here, so that a wrong code that is no longer tried is missed.
func inOrder(codes []wrongCode) string {
	var out []string
	for _, w := range []wrongCode{noCode, emptyCode, garbledStart, garbledMiddle, invalidCode, halfCode, shortCode, firstOfCode} {
		if slices.Contains(codes, w) {
			out = append(out, string(w))
		}
	}
	return strings.Join(out, ", ")
}

func TestLinkBroken(t *testing.T) {
	for _, where := range []string{"query", "header", "path", "alone"} {
		for name, fault := range linkFaults {
			for _, owner := range []bool{false, true} {
				t.Run(fmt.Sprint(where, ", ", name, ", ", owner), func(t *testing.T) {
					a := newLinkApp(where)
					if owner {
						ownerToo(a)
					}
					a.opens = fault.opens
					want := without(fault.codes, nil)
					if where == "path" || where == "alone" { // there, nobody can leave the code away
						want = without(want, []wrongCode{noCode, emptyCode})
					}
					if owner && slices.Contains(want, noCode) {
						r := wantLinks(t, a, a.spec(), "BROKEN "+visitorGetsIn, "BROKEN "+foreignObject, "BROKEN "+visitorGetsIn, "BROKEN "+foreignObject)
						if strings.Contains(r.String(), withoutRightCode) {
							t.Errorf("found twice:\n%s", r)
						}
						return
					}
					if len(want) == 0 {
						wantLinks(t, a, a.spec())
						return
					}
					r := wantLinks(t, a, a.spec(), "BROKEN "+withoutRightCode, "BROKEN "+withoutRightCode)
					for _, f := range r.findings {
						if !strings.HasPrefix(f.evidence, "it opens with: "+inOrder(want)+". ") || !slices.Equal(slices.Sorted(slices.Values(f.actors)), []string{"anna", Anonymous, "ben"}) {
							t.Errorf("want %q:\n%s", want, r)
						}
					}
				})
			}
		}
	}
}

// liveCode accepts the code of any draft.
func liveCode(a *linkApp) {
	a.opens = func(_ *linkDraft, sent *string) bool {
		return sent != nil && *sent != "" && slices.ContainsFunc(slices.Collect(maps.Values(a.drafts)), func(d *linkDraft) bool { return d.code == *sent })
	}
}

func TestLinkOfAnotherObject(t *testing.T) {
	for _, where := range []string{"query", "header", "path"} {
		for _, owner := range []bool{false, true} {
			a := newLinkApp(where, liveCode)
			if owner {
				ownerToo(a)
			}
			r := wantLinks(t, a, a.spec(), "BROKEN "+foreignCode, "BROKEN "+foreignCode)
			if !strings.Contains(r.String(), "and every other wrong code was refused. Check that the code belongs to this draft") || strings.Contains(r.String(), "the code of another object, because") {
				t.Errorf("%s:\n%s", where, r)
			}
		}
	}
	// If any code is good, that of another object is no news.
	a := newLinkApp("query")
	a.opens = linkFaults["what cannot be read opens it"].opens
	if r := check(a.spec()); strings.Contains(r.String(), foreignCode) || strings.Contains(r.String(), "code of another") {
		t.Errorf("found twice:\n%s", r)
	}
	// Nothing but the code names the draft.
	a = newLinkApp("alone")
	if r := wantLinks(t, a, a.spec()); !slices.Contains(r.linkUntried, "GET /i/{code}: the code of another object, because the request names the draft only by its code") {
		t.Errorf("not listed:\n%s", r)
	}
	// One code for all drafts of a user.
	a = newLinkApp("query")
	last := ""
	a.make = func(n int) string {
		if n%50 == 1 {
			last = hexCode(n)
		}
		return last
	}
	if r := check(a.spec()); len(r.brokenBy()) > 0 || !strings.Contains(r.String(), "two objects have the same code") {
		t.Errorf("want a hint:\n%s", r)
	}
	// If the other wrong codes say nothing for sure, that of another object would not either.
	for name, refuse := range map[string]func(http.ResponseWriter){
		"500": func(w http.ResponseWriter) { w.WriteHeader(http.StatusInternalServerError) },
		"200": func(w http.ResponseWriter) { _, _ = io.WriteString(w, "Something else") },
	} {
		a = newLinkApp("query", liveCode)
		a.refuse = func(w http.ResponseWriter, r *http.Request, _ *linkDraft) {
			if strings.ContainsAny(r.URL.Query().Get("code"), "!*~") {
				refuse(w)
				return
			}
			http.NotFound(w, r)
		}
		s := a.spec()
		if name == "200" { // nothing to compare with
			o := s.Objects["draft"]
			o.Missing = Params{"other": "x"}
			s.Objects["draft"] = o
			delete(s.Rules, "GET /mine/{id}")
			leaveOutNew(&s, "GET /mine/{id}")
		}
		delete(s.Rules, a.write())
		delete(s.Requests, a.write())
		leaveOutNew(&s, a.write())
		if r := wantLinks(t, a, s, "INCONCLUSIVE"); !slices.Contains(r.linkUntried, a.read()+": the code of another object, because it is not clear what the other wrong codes did") {
			t.Errorf("%s: not listed:\n%s", name, r)
		}
	}
}

// byTheCode shows the draft of the code, whatever the ID in the address says. Whoever has a code
// sees nothing else then.
func byTheCode(a *linkApp, w http.ResponseWriter, r *http.Request) *linkDraft {
	sent := r.URL.Query().Get("code")
	a.sent = append(a.sent, sent)
	for _, d := range a.drafts {
		if d.code == sent {
			return d
		}
	}
	http.NotFound(w, r)
	return nil
}

func TestLinkIgnoresTheID(t *testing.T) {
	for name, tt := range map[string]struct {
		page, form string
		noMissing  bool
		want       []string
	}{
		"the page shows it":        {"%s", "", false, nil},
		"only a text in Shows":     {"Welcome", "Saved", false, nil},
		"and there is no Missing":  {"Welcome", "Saved", true, []string{"INCONCLUSIVE"}}, // the write is seen in Read
		"the page, and no Missing": {"%s", "", true, nil},
		"it shows both":            {"Welcome %s", "", true, nil},
	} {
		a := newLinkApp("query")
		s := a.spec()
		s.Target = Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasPrefix(r.URL.Path, "/drafts/") {
				a.mux().ServeHTTP(w, r)
				return
			}
			a.mu.Lock()
			defer a.mu.Unlock()
			w.Header().Set("Cache-Control", "no-store")
			d := byTheCode(a, w, r)
			switch {
			case d == nil:
			case r.Method == http.MethodPost:
				d.text = r.FormValue("text")
				_, _ = io.WriteString(w, tt.form)
			case strings.Contains(tt.page, "%s"):
				_, _ = fmt.Fprintf(w, tt.page, d.text)
			default:
				_, _ = io.WriteString(w, tt.page)
			}
		}))
		for key, shows := range map[string]string{a.read(): tt.page, a.write(): tt.form} {
			if q := s.Requests[key]; shows != "%s" {
				q.Shows = strings.TrimSuffix(shows, " %s")
				s.Requests[key] = q
			}
		}
		if tt.noMissing {
			o := s.Objects["draft"]
			o.Missing = nil
			s.Objects["draft"] = o
			delete(s.Rules, "GET /mine/{id}") // it needs one
			leaveOutNew(&s, "GET /mine/{id}")
		}
		t.Run(name, func(t *testing.T) { wantLinks(t, a, s, tt.want...) })
	}
}

// Somebody who knows the code needs no login. That must not keep the attacks on the login of the
// owner from running.
func TestLinkLeavesTheOwnerAttacked(t *testing.T) {
	anything := func(*http.Request) bool { return true }
	a := newLinkApp("query", ownerToo)
	a.guard = anything
	r := wantLinks(t, a, a.spec(), "BROKEN "+crossSiteWrite)
	if len(r.publicWrite) > 0 || !slices.Equal(r.linkCrossSite, []string{a.read(), a.write()}) {
		t.Errorf("wrong lists:\n%s", r)
	}
	// With nothing but the code, there is no login to abuse.
	a = newLinkApp("query")
	a.guard = anything
	r = wantLinks(t, a, a.spec())
	if len(r.publicWrite) > 0 || !slices.Equal(r.linkCrossSite, []string{a.read(), a.write()}) {
		t.Errorf("wrong lists:\n%s", r)
	}

	for name, tt := range map[string]struct {
		owner, greets bool
		want          []string
		open          bool
	}{
		"only the code":       {false, false, nil, true},
		"it greets the user":  {false, true, []string{"BROKEN " + foreignRead}, false},
		"the owner too":       {true, false, []string{"BROKEN " + foreignRead}, true},
		"the owner, greeting": {true, true, []string{"BROKEN " + foreignRead}, false},
	} {
		a := newLinkApp("query")
		if tt.owner {
			ownerToo(a)
		}
		if tt.greets {
			a.page = greets
		}
		a.header = func(h http.Header, r *http.Request) {
			h.Set("Cache-Control", "no-store")
			if o := r.Header.Get("Origin"); o != "" && r.Method == http.MethodGet {
				h.Set("Access-Control-Allow-Origin", o)
				h.Set("Access-Control-Allow-Credentials", "true")
			}
		}
		r := check(a.spec())
		if got := a.onlyOn(t, r, a.read()); !slices.Equal(slices.Compact(got), tt.want) || slices.Contains(r.corsOpen, a.read()) != tt.open {
			t.Errorf("%s: found %q:\n%s", name, got, r)
		}
	}
	// A code that works once is a new one for each origin.
	a = newLinkApp("query", func(a *linkApp) { a.once, a.page = true, greets })
	a.header = func(h http.Header, r *http.Request) {
		h.Set("Cache-Control", "no-store")
		if o := r.Header.Get("Origin"); strings.HasPrefix(o, "http://localhost.") {
			h.Set("Access-Control-Allow-Origin", o)
			h.Set("Access-Control-Allow-Credentials", "true")
		}
	}
	if got := a.onlyOn(t, check(a.spec()), a.read()); !slices.Equal(got, []string{"BROKEN " + foreignRead}) {
		t.Errorf("once: found %q", got)
	}
}

func greets(w http.ResponseWriter, who string, d *linkDraft) {
	_, _ = fmt.Fprintf(w, "I am %s! %s", who, d.text)
}

func TestLinkAndCaches(t *testing.T) {
	for name, tt := range map[string]struct {
		change func(*linkApp)
		want   []string
		line   bool
	}{
		"only the draft":     {func(*linkApp) {}, nil, true},
		"it greets the user": {func(a *linkApp) { a.page = greets }, []string{"BROKEN " + storedAnswer}, true},
		"it names the author": {func(a *linkApp) {
			a.page = func(w http.ResponseWriter, _ string, d *linkDraft) { greets(w, d.owner, d) }
		}, nil, true},
		"the owner, no code": {ownerToo, []string{"BROKEN " + storedAnswer}, true},
		"only with the code": {func(a *linkApp) { ownerToo(a); a.header = noStoreWithoutCode }, nil, true},
		"never with the code": {func(a *linkApp) {
			a.page = greets
			a.header = func(h http.Header, _ *http.Request) { h.Set("Cache-Control", "no-store") }
		}, nil, false},
		"it is not to be kept": {func(a *linkApp) {
			a.header = func(h http.Header, _ *http.Request) { h.Set("Cache-Control", "private, no-store") }
		}, nil, false},
	} {
		a := newLinkApp("query", func(a *linkApp) { a.header = func(http.Header, *http.Request) {} }, tt.change)
		r := check(a.spec())
		if got := a.onlyOn(t, r, a.read()); !slices.Equal(got, tt.want) || slices.Contains(r.linkStored, a.read()) != tt.line {
			t.Errorf("%s: found %q, want %q:\n%s", name, got, tt.want, r)
		}
		if slices.Contains(r.linkStored, a.write()) {
			t.Errorf("%s: a write is listed", name)
		}
	}
	a := newLinkApp("query", func(a *linkApp) { a.header = func(http.Header, *http.Request) {} })
	s := a.spec()
	s.SkipChecks[NoStore] = "a proxy adds it"
	if r := wantLinks(t, a, s); len(r.linkStored) > 0 {
		t.Errorf("listed although it is skipped:\n%s", r)
	}
}

func noStoreWithoutCode(h http.Header, r *http.Request) {
	if !r.URL.Query().Has("code") {
		h.Set("Cache-Control", "no-store")
	}
}

// Nobody can say that a wrong code was refused if nothing shows that the right one worked.
func TestLinkNeedsProof(t *testing.T) {
	blank := func(a *linkApp) {
		a.page = func(w http.ResponseWriter, _ string, _ *linkDraft) { _, _ = io.WriteString(w, "Welcome") }
	}
	set := func(key string, shows string) func(*linkApp, *Spec) {
		return func(a *linkApp, s *Spec) {
			q := s.Requests[map[string]string{"read": a.read(), "write": a.write()}[key]]
			q.Shows = shows
			s.Requests[map[string]string{"read": a.read(), "write": a.write()}[key]] = q
		}
	}
	noRead := func(_ *linkApp, s *Spec) {
		o := s.Objects["draft"]
		o.Read = ""
		s.Objects["draft"] = o
	}
	nothing := func(*linkApp, *Spec) {}
	for name, tt := range map[string]struct {
		app  func(*linkApp)
		spec func(*linkApp, *Spec)
		want string
	}{
		"the page shows no marker": {blank, nothing, "the response to an allowed actor does not show the marker"},
		"the page has Shows":       {blank, set("read", "Welcome"), ""},
		"Shows is wrong":           {blank, set("read", "Hello"), "the response to an allowed actor lacks the text in Shows"},
		"no Read":                  {func(*linkApp) {}, noRead, "nothing proves that the write by an allowed actor worked"},
		"no Read, but Shows": {func(a *linkApp) {
			a.form = func(w http.ResponseWriter, _ *linkDraft) { _, _ = io.WriteString(w, "Saved") }
		}, func(a *linkApp, s *Spec) { noRead(a, s); set("write", "Saved")(a, s) }, ""},
		"the right code does not work": {func(a *linkApp) { a.opens = func(*linkDraft, *string) bool { return false } }, nothing, "this was a visitor with the right code"},
		"it goes to the login page":    {func(a *linkApp) { a.opens = func(*linkDraft, *string) bool { return false }; a.refuse = toLogin }, nothing, "an allowed actor got the answer of a refusal"},
		"everything looks the same": {func(a *linkApp) {
			blank(a)
			a.refuse = func(w http.ResponseWriter, _ *http.Request, _ *linkDraft) { a.page(w, "", nil) }
		}, nothing, "1 inconclusive"},
		"only somebody signed in may": {func(a *linkApp) { a.refuse = toLogin; a.opens = nil }, nothing, "an allowed actor got the answer of a refusal"},
		"a wrong code ends in a mistake": {func(a *linkApp) {
			a.refuse = func(w http.ResponseWriter, _ *http.Request, _ *linkDraft) { w.WriteHeader(500) }
		}, nothing, "the attack with a wrong code ended in an error"},
		"too many wrong codes": {func(a *linkApp) {
			a.refuse = func(w http.ResponseWriter, _ *http.Request, _ *linkDraft) { w.WriteHeader(429) }
		}, nothing, "this was with: no code, an empty code, one character changed at the start, one"},
	} {
		t.Run(name, func(t *testing.T) {
			a := newLinkApp("query", tt.app)
			if a.opens == nil {
				a.opens = func(d *linkDraft, sent *string) bool { return false && d.is(sent) }
			}
			s := a.spec()
			tt.spec(a, &s)
			r := check(s)
			a.noCodes(t, r.String())
			if tt.want == "" && !r.green() || tt.want != "" && !strings.Contains(r.String(), tt.want) || len(r.brokenBy()) > 0 {
				t.Errorf("want %q:\n%s", tt.want, r)
			}
		})
	}
}

func toLogin(w http.ResponseWriter, r *http.Request, _ *linkDraft) {
	http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
}

// An application may count wrong codes, and Read shows that. The right one may only count, too.
func TestLinkCountsTries(t *testing.T) {
	for name, tt := range map[string]struct {
		wrong, right bool // what is counted
		opens        bool // a wrong code does the same as the right one
		want         []string
	}{
		"wrong ones":         {true, false, false, []string{"INCONCLUSIVE", "INCONCLUSIVE"}},
		"right ones":         {false, true, false, nil},
		"right ones, a hole": {false, true, true, []string{"BROKEN " + withoutRightCode}},
	} {
		a := newLinkApp("query")
		if tt.opens {
			a.opens = linkFaults["what cannot be read opens it"].opens
		}
		counts := map[string]int{}
		refuse, form := a.refuse, a.form
		a.refuse = func(w http.ResponseWriter, r *http.Request, d *linkDraft) {
			if d != nil && tt.wrong {
				counts[d.id]++
			}
			refuse(w, r, d)
		}
		s := a.spec()
		if tt.right { // the write is a vote
			a.form = func(w http.ResponseWriter, d *linkDraft) { counts[d.id]++; form(w, d) }
			q := s.Requests[a.write()]
			q.Body = Body{}
			s.Requests[a.write()] = q
			delete(s.Rules, a.read())
			delete(s.Requests, a.read())
			leaveOutNew(&s, a.read())
		}
		h := a.mux()
		s.Target = Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			text := map[string]string{}
			if tt.right && r.Method == http.MethodPost {
				for id, d := range a.drafts {
					text[id] = d.text
				}
			}
			h.ServeHTTP(w, r)
			for id, old := range text {
				a.drafts[id].text = old
			}
			if id, ok := strings.CutPrefix(r.URL.Path, "/mine/"); ok {
				_, _ = fmt.Fprintf(w, "<p>%d", counts[id])
			}
		}))
		t.Run(name, func(t *testing.T) { wantLinks(t, a, s, tt.want...) })
	}
}

// A wrong code can tell that the draft exists.
func TestLinkTellsThatItExists(t *testing.T) {
	text := func(status int) func(*linkApp) {
		return func(a *linkApp) {
			a.refuse = func(w http.ResponseWriter, r *http.Request, d *linkDraft) {
				if d == nil {
					http.NotFound(w, r)
					return
				}
				w.WriteHeader(status)
				_, _ = io.WriteString(w, "The code is wrong.")
			}
		}
	}
	// The answer is only another one if the code cannot be read.
	invalid := func(a *linkApp) {
		a.refuse = func(w http.ResponseWriter, r *http.Request, d *linkDraft) {
			if _, err := hex.DecodeString(r.URL.Query().Get("code")); d != nil && err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			http.NotFound(w, r)
		}
	}
	sameStatus := func(a *linkApp) {
		a.refuse = func(w http.ResponseWriter, r *http.Request, d *linkDraft) {
			w.WriteHeader(http.StatusNotFound)
			if d != nil && r.URL.Query().Get("code") != "" {
				_, _ = io.WriteString(w, "The code is wrong.")
			}
		}
	}
	signs := func(a *linkApp) { // no character can be changed
		a.make = func(n int) string { return strings.Repeat("-", n+1) }
	}
	// What the form of a code brings is the same for a missing draft.
	byForm := func(a *linkApp) {
		a.refuse = func(w http.ResponseWriter, r *http.Request, _ *linkDraft) {
			if _, err := hex.DecodeString(r.URL.Query().Get("code")); err != nil {
				_, _ = io.WriteString(w, "This is no code.")
				return
			}
			_, _ = io.WriteString(w, "The code is wrong.")
		}
	}
	ref := func(key string) func(*Spec) {
		return func(s *Spec) { o := s.Objects["draft"]; o.Missing = Params{key: "x"}; s.Objects["draft"] = o }
	}
	reveals := func(a *linkApp) { a.rule = a.rule.RevealsExistence() }
	told, link2, unclear := "BROKEN "+foreignShows, "BROKEN "+foreignCode, "INCONCLUSIVE"
	for name, tt := range map[string]struct {
		change []func(*linkApp)
		spec   func(*Spec)
		want   []string
		line   bool
	}{
		"403":                        {[]func(*linkApp){text(403)}, nil, []string{told, told}, false},
		"400 for one with a mistake": {[]func(*linkApp){invalid}, nil, []string{told, told}, false},
		"403, nothing but signs":     {[]func(*linkApp){text(403), signs}, nil, []string{told, told}, false},
		"404 without one, else 404":  {[]func(*linkApp){sameStatus}, nil, []string{told, told}, false},
		"to the login page":          {[]func(*linkApp){func(a *linkApp) { a.refuse = toLogin }}, nil, nil, false},
		"the same, and no Missing":   {[]func(*linkApp){func(a *linkApp) { a.refuse = toLogin }}, ref("other"), nil, true},
		"200":                        {[]func(*linkApp){text(200)}, nil, []string{told, told}, false},
		"403, the owner too":         {[]func(*linkApp){text(403), ownerToo}, nil, []string{told, told}, false},
		"403, accepted":              {[]func(*linkApp){text(403), reveals}, nil, nil, false},
		"200, accepted":              {[]func(*linkApp){text(200), reveals}, nil, []string{unclear}, false}, // the write is seen in Read
		"by the form of the code":    {[]func(*linkApp){byForm}, nil, nil, false},
		"no Missing that fits":       {[]func(*linkApp){text(403)}, ref("other"), nil, true},
		"Missing has only the code":  {[]func(*linkApp){text(403)}, ref("code"), nil, true},
		"no Missing, and 200":        {[]func(*linkApp){text(200)}, ref("other"), []string{unclear}, true},
		"no Missing, 200, and Shows": {[]func(*linkApp){text(200)}, func(s *Spec) { ref("other")(s); showsHeading(s) }, nil, true},
		"403, and one for others":    {[]func(*linkApp){text(403), liveCode}, nil, []string{told, link2, told, link2}, false},
		"403, and none opens it":     {[]func(*linkApp){text(403), func(a *linkApp) { a.opens = func(*linkDraft, *string) bool { return false } }}, nil, []string{unclear, unclear}, false},
		"200, and none opens it":     {[]func(*linkApp){text(200), func(a *linkApp) { a.opens = func(*linkDraft, *string) bool { return false } }}, ref("other"), []string{unclear, unclear}, false},
		"only signs, else 404":       {[]func(*linkApp){sameStatus, signs}, nil, []string{told, told}, false},
	} {
		t.Run(name, func(t *testing.T) {
			a := newLinkApp("query", tt.change...)
			s := a.spec()
			if tt.spec != nil {
				tt.spec(&s)
				delete(s.Rules, "GET /mine/{id}") // it needs a Missing
				leaveOutNew(&s, "GET /mine/{id}")
			}
			r := wantLinks(t, a, s, tt.want...)
			if listed := slices.ContainsFunc(r.existence, func(l string) bool { return strings.HasPrefix(l, a.read()) }); listed != tt.line {
				t.Errorf("listed: %v\n%s", listed, r)
			}
			for _, u := range r.access[a.read()] {
				if slices.Contains(tt.want, told) && strings.Contains(u.Object, "a wrong code") && u.Result == refused {
					t.Errorf("the snapshot would say that nothing is wrong: %+v", u)
				}
			}
			for _, f := range r.findings {
				if f.id == foreignShows && (!strings.Contains(f.repeat, "both with a wrong code") || len(f.actors) != 3) && !strings.Contains(name, "owner") {
					t.Errorf("wrong text:\n%s", r)
				}
			}
		})
	}
}

func showsHeading(s *Spec) {
	for key, q := range s.Requests {
		if strings.HasPrefix(key, "GET /drafts") {
			q.Shows = "<h1>Draft</h1>"
			s.Requests[key] = q
		}
	}
}

// A part of the page is for everybody.
func TestLinkWithAPublicPart(t *testing.T) {
	a := newLinkApp("query")
	a.rule = a.rule.RevealsExistence()
	a.refuse = func(w http.ResponseWriter, r *http.Request, d *linkDraft) {
		if d == nil || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, "Number "+d.id+" is not published yet.")
	}
	s := a.spec()
	r := wantLinks(t, a, s, "INCONCLUSIVE")
	if !strings.Contains(r.String(), "Set Request.Shows to a text that only the right code brings. This was with: no code, an empty code, one character changed at the start,") {
		t.Errorf("no advice:\n%s", r)
	}
	showsHeading(&s)
	wantLinks(t, a, s)
}

func TestLinkConfiguration(t *testing.T) {
	link := access.Link("draft", "code")
	query := func(q map[string]string) func(*linkApp, *Spec) {
		return func(a *linkApp, s *Spec) { q0 := s.Requests[a.read()]; q0.Query = q; s.Requests[a.read()] = q0 }
	}
	for name, tt := range map[string]struct {
		where  string
		rule   access.Rule
		change func(*linkApp, *Spec)
		want   string
	}{
		"Public":         {"query", access.AnyOf(access.Public, link), nil, "Public is combined with Link"},
		"Nobody":         {"query", access.AnyOf(access.Nobody, link), nil, "Nobody is combined with something else"},
		"WithRole":       {"query", link.WithRole("user"), nil, "WithRole is used without Owner"},
		"unknown object": {"query", access.Link("page", "code"), nil, "the rule names an unknown object"},
		"unknown code":   {"query", access.Link("draft", "secret"), query(map[string]string{"code": "{secret}"}), "New of draft returns no code"},
		"no name":        {"query", access.Link("draft", " "), nil, "Link names no code"},
		"two codes":      {"query", access.AnyOf(link, access.Link("draft", "id")), nil, "the rule has two different codes"},
		"two objects":    {"query", link.On("page"), nil, "the rule is ambiguous"},
		"nowhere":        {"query", link, query(nil), "the request has no code"},
		"another key":    {"query", link, query(map[string]string{"code": "{cod}"}), "the request has no code"},
		"a fixed one": {"query", link, func(a *linkApp, s *Spec) {
			q := s.Requests[a.read()]
			q.Params = Params{"code": "x"}
			s.Requests[a.read()] = q
		}, "Request.Params has the code"},
		"twice is once":    {"query", access.AnyOf(link, link), nil, ""},
		"bound by Param":   {"query", link.Param("key", "draft", "code"), query(map[string]string{"code": "{key}"}), ""},
		"in a longer text": {"query", link, query(map[string]string{"code": "{code}", "v": "1"}), ""},
		"an unused key": {"query", link, func(a *linkApp, s *Spec) {
			q := s.Requests[a.read()]
			q.Params = Params{"x": "x"}
			s.Requests[a.read()] = q
		}, "Request.Params has a key that is not used"},
		"bound, owner too": {"query", access.AnyOf(access.Owner("draft"), link).Param("key", "draft", "code"), query(map[string]string{"code": "{key}"}), ""},
	} {
		t.Run(name, func(t *testing.T) {
			a := newLinkApp(tt.where)
			if strings.Contains(name, "owner") {
				ownerToo(a)
			}
			s := a.spec()
			s.Rules[a.read()] = tt.rule
			if tt.change != nil {
				tt.change(a, &s)
			}
			r := check(s)
			a.noCodes(t, r.String())
			if tt.want == "" && !r.green() || tt.want != "" && (len(r.brokenBy()) > 0 || r.count(inconclusive) != 1 || !strings.Contains(r.String(), tt.want)) {
				t.Errorf("want %q:\n%s", tt.want, r)
			}
		})
	}
	// In the Body.
	for where, want := range map[string]string{"nowhere": "the code is only in the Body", "query": "the code is in the Body too", "path": ""} {
		a := newLinkApp(where)
		if where == "nowhere" {
			a = newLinkApp("query")
		}
		s := a.spec()
		q := s.Requests[a.write()]
		q.Body = Form(url.Values{"text": {Marker}, "code": {"{code}"}})
		if where == "nowhere" {
			q.Query = nil
		}
		s.Requests[a.write()] = q
		if r := check(s); want == "" && !r.green() || want != "" && !strings.Contains(r.String(), want) {
			t.Errorf("%s: want %q:\n%s", where, want, r)
		}
	}
}

// Read is the link itself, and it works once.
func TestLinkUsedUpByRead(t *testing.T) {
	for _, tt := range []struct {
		owner bool
		want  string
	}{{false, "Read of draft shows it only once"}, {true, ""}} {
		a := newLinkApp("query", func(a *linkApp) { a.once = true })
		if tt.owner {
			ownerToo(a)
		}
		s := a.spec()
		o := s.Objects["draft"]
		o.Read = a.read()
		s.Objects["draft"] = o
		delete(s.Rules, "GET /mine/{id}")
		leaveOutNew(&s, "GET /mine/{id}")
		r := check(s)
		if len(r.brokenBy()) > 0 || tt.want == "" && !r.green() || !strings.Contains(r.String(), tt.want) {
			t.Errorf("want %q:\n%s", tt.want, r)
		}
		if !tt.owner { // the page itself can be judged
			delete(s.Rules, a.write())
			delete(s.Requests, a.write())
			leaveOutNew(&s, a.write())
			if r := check(s); !r.green() {
				t.Errorf("only the page:\n%s", r)
			}
			a.opens = linkFaults["what cannot be read opens it"].opens
			if r := check(s); !nothingBut(r, broken, withoutRightCode, a.read()) {
				t.Errorf("only the page, with a fault:\n%s", r)
			}
		}
	}
}

// What is in a file or a report never has a code.
func TestLinkFiles(t *testing.T) {
	inFolder(t)
	all := func() string {
		out := ""
		for _, name := range []string{snapFile, baseFile} {
			b, err := os.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			out += string(b)
		}
		return out
	}
	build := func(link bool, fault string) (*linkApp, Spec) {
		a := newLinkApp("query", ownerToo)
		if !link {
			a.rule = access.Owner("draft")
		}
		if fault != "" {
			a.opens = linkFaults[fault].opens
		}
		s := a.spec()
		if !link {
			q := s.Requests[a.write()]
			q.Query = nil
			s.Requests = map[string]Request{a.write(): q}
		}
		s.Snapshot, s.Baseline = snapFile, baseFile
		return a, s
	}
	// A baseline from before the rule had a Link knows nothing of the new attacks.
	_, s := build(false, "")
	write := func(s Spec) {
		for _, kind := range []string{baselineKind, snapshotKind} {
			runFiles(t, s, kind)
		}
	}
	write(s)
	if r := runFiles(t, s, ""); !r.green() || strings.Contains(all(), "LINK") {
		t.Fatalf("without a Link:\n%s\n%s", r, all())
	}
	a, s := build(true, "")
	r := runFiles(t, s, "")
	if !strings.Contains(r.String(), withoutRightCode) || !strings.Contains(r.String(), foreignCode) {
		t.Errorf("no word about the new attacks:\n%s", r)
	}
	runFiles(t, s, baselineKind)
	if r = runFiles(t, s, ""); !strings.Contains(r.String(), "+ rule: whoever knows the code of draft") {
		t.Errorf("no word about the new rule:\n%s", r)
	}
	write(s)
	if r = runFiles(t, s, ""); !r.green() {
		t.Errorf("after the update:\n%s", r)
	}
	for _, want := range []string{
		`"rule": ["owner of draft", "whoever knows the code of draft"]`,
		`{"actor": "anonymous", "object": "of another user, with the right code", "result": "allowed"}`,
		`{"actor": "anonymous", "object": "of another user, with a wrong code", "result": "refused"}`,
		`{"actor": "ben", "object": "of another user, with a wrong code", "result": "refused"}`,
		`{"actor": "ben", "object": "of another user", "result": "refused"}`,
		`{"actor": "ben", "object": "own", "result": "allowed"}`,
	} {
		if !strings.Contains(all(), want) {
			t.Errorf("the snapshot lacks %s:\n%s", want, all())
		}
	}
	a.noCodes(t, r.String(), all())

	// Accepted by the baseline, and by an exception.
	forget(t)
	if err := os.Remove(baseFile); err != nil {
		t.Fatal(err)
	}
	a, s = build(true, "what cannot be read opens it")
	runFiles(t, s, "baseline")
	s.Snapshot = ""
	r = runFiles(t, s, "")
	if !r.green() || len(r.inBaseline) != 2 {
		t.Errorf("not accepted:\n%s\n%s", r, all())
	}
	a.noCodes(t, r.String(), all())
	s.Baseline = ""
	found := check(s)
	for _, route := range []string{a.read(), a.write()} {
		s.Exceptions = append(s.Exceptions, Exception{Finding: withoutRightCode, Evidence: evidenceOf(found, withoutRightCode, route), Route: route, Actors: []string{"anna", "ben", Anonymous}, Until: "2027-01-31", Reason: "fixed next week"})
	}
	if r = check(s); !r.green() || len(r.accepted) != 2 {
		t.Errorf("no exception:\n%s", r)
	}
	a.noCodes(t, r.String())
}

// No wrong code means the same as the right one, in any usual way to write a number of bytes, and it
// is never the right one of another object.
func TestWrongCodes(t *testing.T) {
	random := func(n int) []byte { b := make([]byte, n); _, _ = rand.Read(b); return b }
	same := func(decode func(string) ([]byte, error)) func(a, b string) bool {
		return func(a, b string) bool {
			x, _ := decode(a)
			y, err := decode(b)
			return err == nil && string(x) == string(y)
		}
	}
	noEnd := func(c interface{ DecodeString(string) ([]byte, error) }) func(string) ([]byte, error) {
		return func(s string) ([]byte, error) { return c.DecodeString(strings.TrimRight(s, "=")) }
	}
	rawStd, rawURL, raw32 := base64.RawStdEncoding, base64.RawURLEncoding, base32.StdEncoding.WithPadding(base32.NoPadding)
	upper := func(s string) ([]byte, error) { return raw32.DecodeString(strings.ToUpper(strings.TrimRight(s, "="))) }
	formats := map[string]struct {
		make func() string
		same func(a, b string) bool
	}{
		"hex":     {func() string { return hex.EncodeToString(random(8)) }, same(hex.DecodeString)},
		"HEX":     {func() string { return strings.ToUpper(hex.EncodeToString(random(8))) }, same(hex.DecodeString)},
		"base32":  {func() string { return base32.StdEncoding.EncodeToString(random(9)) }, same(upper)},
		"decimal": {func() string { return fmt.Sprintf("%06d", 1000+int(random(1)[0])) }, func(a, b string) bool { return strings.TrimLeft(a, "0") == strings.TrimLeft(b, "0") }},
		"UUID": {func() string {
			b := hex.EncodeToString(random(16))
			return b[:8] + "-" + b[8:12] + "-" + b[12:16] + "-" + b[16:20] + "-" + b[20:]
		},
			func(a, b string) bool {
				return strings.EqualFold(strings.ReplaceAll(a, "-", ""), strings.ReplaceAll(b, "-", ""))
			}},
	}
	for n := 1; n < 20; n++ {
		formats[fmt.Sprint("base64, ", n)] = struct {
			make func() string
			same func(a, b string) bool
		}{func() string { return base64.StdEncoding.EncodeToString(random(n)) }, same(noEnd(rawStd))}
		formats[fmt.Sprint("base64 for addresses, ", n)] = struct {
			make func() string
			same func(a, b string) bool
		}{func() string { return rawURL.EncodeToString(random(n)) }, same(noEnd(rawURL))}
		formats[fmt.Sprint("two parts, ", n)] = struct {
			make func() string
			same func(a, b string) bool
		}{func() string { return rawURL.EncodeToString(random(n)) + "." + rawURL.EncodeToString(random(n)) }, func(a, b string) bool {
			a1, a2, _ := strings.Cut(a, ".")
			b1, b2, _ := strings.Cut(b, ".")
			decoded := same(noEnd(rawURL))
			return decoded(a1, b1) && decoded(a2, b2)
		}}
	}
	// Only the last character is left to change if both codes begin with the same names, and nothing else
	// comes before it, as in "e_8" and "e_5".
	names := regexp.MustCompile(`^((([a-z]+|[A-Z]+)[0-9]{0,2})?[-_.])+$`)
	onlyLast := func(code, other string) bool {
		start := code[:len(code)-1]
		return names.MatchString(start) && strings.HasPrefix(other, start)
	}
	for name, f := range formats {
		none := map[wrongCode]int{}
		for range 300 {
			code := f.make()
			codes := []string{f.make(), code}
			for _, w := range wrongCodes {
				if w == noCode || w == emptyCode || w == otherCode {
					continue
				}
				list := w.candidates(code, codes)
				if len(list) == 0 {
					none[w]++
				}
				for _, wrong := range list {
					if f.same(code, wrong) {
						t.Errorf("%s: %s is as good as %s (%s)", name, wrong, code, w)
					}
					if (w == garbledStart || w == garbledMiddle || w == invalidCode) != (len(wrong) == len(code)) || wrong[len(wrong)-1] != code[len(code)-1] && len(wrong) == len(code) && !onlyLast(code, codes[0]) && name != "decimal" {
						t.Errorf("%s: %s is not %s of %s", name, wrong, w, code)
					}
				}
			}
			if name != "decimal" && f.same(code, scramble(code, 0)) && len(code) > 12 {
				t.Errorf("%s: scrambled to the same", name)
			}
		}
		if short := slices.ContainsFunc([]string{", 1", ", 2", ", 3", ", 4"}, func(n string) bool { return strings.HasSuffix(name, n) }); len(none) > 0 && !short {
			t.Errorf("%s: could not be made wrong: %v", name, none)
		}
	}
	for _, tt := range []struct {
		code  string
		codes []string
		how   wrongCode
		want  []string
	}{
		{"7", nil, garbledStart, []string{"2", "3", "4", "5", "6"}},
		{"7", nil, garbledMiddle, nil}, {"7", nil, halfCode, nil}, {"7", nil, shortCode, nil}, {"7", nil, firstOfCode, nil}, {"7", nil, invalidCode, []string{"!"}},
		{"a-bc", nil, garbledStart, []string{"b-bc", "c-bc", "d-bc", "e-bc", "f-bc"}}, {"a.bc", nil, garbledStart, []string{"a.ac", "a.cc", "a.dc", "a.ec", "a.fc"}},
		{"ab", nil, garbledStart, []string{"bb", "cb", "db", "eb", "fb"}}, {"ab", nil, garbledMiddle, nil}, {"ab", nil, shortCode, []string{"a"}},
		{"Zq9", nil, garbledStart, []string{"Aq9", "Bq9", "Cq9", "Dq9", "Eq9", "Fq9"}},
		{"in_xyz", []string{"in_xyz", "in_xab"}, garbledStart, []string{"in_ayz", "in_byz", "in_cyz", "in_dyz", "in_eyz", "in_fyz"}},
		{"a!bc", nil, invalidCode, []string{"a!*c"}}, {"abcd==", nil, shortCode, []string{"abc"}}, {"abcdef==", nil, halfCode, []string{"abc"}},
		{"e_8", []string{"e_5", "e_8"}, invalidCode, []string{"e_!"}}, {"e68", []string{"e65", "e68"}, invalidCode, []string{"e!8"}}, {"6_8", []string{"6_5", "6_8"}, invalidCode, []string{"!_8"}},
		{"in_7", []string{"in_7", "in_8"}, invalidCode, []string{"in_!"}}, {"in_7", []string{"in_7", "in_8"}, garbledStart, nil},
		{"--", nil, garbledStart, nil}, {"--", nil, invalidCode, []string{"!-"}},
	} {
		if got := slices.Sorted(slices.Values(tt.how.candidates(tt.code, tt.codes))); !slices.Equal(got, tt.want) {
			t.Errorf("%s of %s: %q, want %q", tt.how, tt.code, got, tt.want)
		}
	}
}

// A wrong code is never the right one of something else.
func TestWrongCodeIsNobodys(t *testing.T) {
	for _, tt := range []struct {
		code string
		live []string
		want []string
	}{
		{"17", []string{"27", "037", "47", "57"}, []string{"67", "77"}},
		{"17", []string{"27", "037", "47", "57", "67", "77"}, []string{""}},
		{"ab", []string{"BB", "cB", "DB", "eb"}, []string{"fb"}},
	} {
		r := &runner{codes: map[string][]string{"draft": append(tt.live, tt.code)}}
		pl := plan{link: &linked{object: "draft", code: "code", keys: []string{"code"}}}
		got := map[string]bool{}
		for range 60 {
			var out outcome
			params, _, prob := r.spoil(pl, cell{code: garbledStart}, Params{"code": tt.code}, Params{"code": tt.code}, &out)
			if out.untried != (tt.want[0] == "") || prob != nil {
				t.Fatalf("%s: untried is %v", tt.code, out.untried)
			}
			if out.untried {
				params["code"] = ""
			}
			got[params["code"]] = true
		}
		if codes := slices.Sorted(maps.Keys(got)); !slices.Equal(codes, tt.want) {
			t.Errorf("%s: sent %q, want %q", tt.code, codes, tt.want)
		}
	}
}

// Where a wrong code cannot be made or sent, the report says so.
func TestLinkUntried(t *testing.T) {
	const tooShort = ", because the code is too short, or what is left is the code of another object"
	n := 0
	digit := func(int) string { n++; return fmt.Sprint(n % 10) }
	a := newLinkApp("query", func(a *linkApp) { a.make = digit })
	s := a.spec()
	r := check(s)
	for _, w := range []wrongCode{garbledMiddle, halfCode, shortCode, firstOfCode} {
		if !slices.Contains(r.linkUntried, a.read()+": "+string(w)+tooShort) {
			t.Errorf("%s is not listed:\n%s", w, r)
		}
	}
	if len(r.brokenBy()) > 0 {
		t.Errorf("a false alarm:\n%s", r)
	}

	// A wrong code is never the right one of another draft, also if the numbers follow each other.
	a = newLinkApp("alone", func(a *linkApp) { a.make = func(n int) string { return fmt.Sprint(n) } })
	r = check(a.spec())
	if len(r.brokenBy()) > 0 || len(r.linkUntried) == 0 {
		t.Errorf("numbers:\n%s", r)
	}

	// The address without the code belongs to something else.
	for _, other := range []string{"GET /drafts/{id}", "GET /drafts/", "GET /"} {
		a = newLinkApp("path")
		m := a.mux()
		m.HandleFunc(other, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "Hello") })
		s = a.spec()
		s.Target, s.Routes = Handler(m), m.Routes()
		s.Rules[other] = access.Public
		s.Requests[other] = Request{Params: Params{Tail: "x"}, Shows: "Hello"}
		if other == "GET /drafts/{id}" {
			s.Requests[other] = Request{Params: Params{"id": "1"}, Shows: "Hello"}
		}
		if r = wantLinks(t, a, s); !slices.Contains(r.linkUntried, a.read()+": an empty code, because that is the address of another route") {
			t.Errorf("%s is not listed:\n%s", other, r)
		}
	}
	// The handler for every other address is none for this one.
	a = newLinkApp("path")
	m := a.mux()
	m.HandleFunc("GET /", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "Hello") })
	s = a.spec()
	s.Target, s.Routes = Handler(m), append(s.Routes, route.Fallback)
	s.Rules["GET "+route.Fallback] = access.Public
	s.Requests["GET "+route.Fallback] = Request{Shows: "Hello"}
	if r = wantLinks(t, a, s); !slices.Contains(r.linkUntried, a.read()+": an empty code, because that is the address of another route") {
		t.Errorf("the fallback is not listed:\n%s", r)
	}
	// Routes does not say that something answers there.
	a = newLinkApp("path")
	s = a.spec()
	do := s.Target.do
	s.Target.do = func(r *http.Request) exchange {
		if out := do(r); out.status != http.StatusNotFound || !strings.HasSuffix(r.URL.Path, "/") {
			return out
		}
		return exchange{status: 200, header: http.Header{}, body: "Hello"}
	}
	if r = wantLinks(t, a, s); !slices.Contains(r.linkUntried, a.read()+": an empty code, because that address is answered without an error, perhaps by something else") {
		t.Errorf("not listed:\n%s", r)
	}
	if !slices.Equal(r.linkInPath, []string{a.read(), a.write()}) {
		t.Errorf("no line about the path:\n%s", r)
	}
	// The other places have nothing to list.
	for _, where := range []string{"query", "header"} {
		a = newLinkApp(where)
		if r = wantLinks(t, a, a.spec()); len(r.linkUntried) > 0 || len(r.linkInPath) > 0 {
			t.Errorf("a needless line:\n%s", r)
		}
	}
}

// The application lets the owner in, and the rule does not say so. That is no question of the code.
func TestLinkAndTheOwner(t *testing.T) {
	for _, owners := range [][]string{nil, {"anna"}} {
		a := newLinkApp("query")
		a.free = func(who string, d *linkDraft) bool { return who == d.owner }
		s := a.spec()
		o := s.Objects["draft"]
		o.Owners = owners
		s.Objects["draft"] = o
		if owners != nil {
			delete(s.Rules, "GET /mine/{id}") // it needs a second owner
			leaveOutNew(&s, "GET /mine/{id}")
		}
		wantLinks(t, a, s)
	}
}

// Nobody needs to leave out a second and a third code if none is needed at all.
func TestLinkIsNotChecked(t *testing.T) {
	a := newLinkApp("query")
	a.opens = func(*linkDraft, *string) bool { return true }
	for _, f := range wantLinks(t, a, a.spec(), "BROKEN "+withoutRightCode, "BROKEN "+withoutRightCode).findings {
		if !strings.HasPrefix(f.evidence, "it opens with: no code. ") || !strings.Contains(f.evidence, "Refuse when there is no code") {
			t.Errorf("evidence: %s", f.evidence)
		}
	}
}

// Nothing but the code in Query names the draft, and wrong ones are answered with 200.
func TestLinkOnlyInQuery(t *testing.T) {
	for name, tt := range map[string]struct {
		half string // the answer if only the end of the code is right
		want []string
	}{
		"a text for no code, and one for a wrong one": {"This link does not work.", nil},
		"a part of a page": {"A draft of anna", []string{"INCONCLUSIVE"}},
	} {
		a := newLinkApp("query")
		m := a.mux()
		m.HandleFunc("GET /open", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			a.mu.Lock()
			defer a.mu.Unlock()
			code := r.URL.Query().Get("code")
			a.sent = append(a.sent, code)
			for _, d := range a.drafts {
				if d.code == code {
					_, _ = io.WriteString(w, d.text)
					return
				}
				if len(code) > 40 && strings.HasSuffix(d.code, code[56:]) {
					_, _ = io.WriteString(w, tt.half)
					return
				}
			}
			if code == "" {
				_, _ = io.WriteString(w, "Type in your code. "+[]string{"Look in your mail.", "Ask the author."}[mathrand.IntN(2)])
				return
			}
			_, _ = io.WriteString(w, "This link does not work.")
		})
		s := a.spec()
		s.Target, s.Routes = Handler(m), m.Routes()
		s.Rules["GET /open"] = a.rule
		s.Requests["GET /open"] = s.Requests[a.read()]
		r := check(s)
		if got := a.onlyOn(t, r, "GET /open"); !slices.Equal(got, tt.want) {
			t.Errorf("%s: found %q, want %q:\n%s", name, got, tt.want, r)
		}
	}
}

// A write that shows its success only in its answer may have taken effect in spite of a refusal.
func TestLinkUncheckedWrite(t *testing.T) {
	a := newLinkApp("query")
	a.form = func(w http.ResponseWriter, _ *linkDraft) { _, _ = io.WriteString(w, "Saved") }
	s := a.spec()
	o := s.Objects["draft"]
	o.Read = ""
	s.Objects["draft"] = o
	q := s.Requests[a.write()]
	q.Shows = "Saved"
	s.Requests[a.write()] = q
	if r := wantLinks(t, a, s); !slices.Contains(r.unchecked, a.write()) || slices.Contains(r.unchecked, a.read()) {
		t.Errorf("listed: %q", r.unchecked)
	}
}

// Only the text in Shows tells, and nothing but the code names the draft.
func TestLinkFoundByShows(t *testing.T) {
	build := func(open func(sent string) bool) (*linkApp, Spec) {
		a := newLinkApp("alone")
		a.page = func(w http.ResponseWriter, _ string, _ *linkDraft) { _, _ = io.WriteString(w, "Accept the invitation") }
		a.opens = func(d *linkDraft, sent *string) bool { return d.is(sent) || open(*sent) }
		s := a.spec()
		s.Requests[a.read()] = Request{Shows: "Accept"}
		delete(s.Rules, a.write())
		delete(s.Requests, a.write())
		leaveOutNew(&s, a.write())
		return a, s
	}
	a, s := build(func(sent string) bool { return len(sent) == 63 })
	wantLinks(t, a, s, "BROKEN "+withoutRightCode)
	// It was the code of something that was there before.
	tries := 0
	_, s = build(func(sent string) bool { tries++; return tries == 40 })
	if r := check(s); len(r.brokenBy()) > 0 || !strings.Contains(r.String(), "a wrong code opened something once, and not again") {
		t.Errorf("want a hint:\n%s", r)
	}
}

// The rest of what a rule can say, next to a Link.
func TestLinkWithOthers(t *testing.T) {
	byRole := func(roles ...string) func(who string, d *linkDraft) bool {
		return func(who string, _ *linkDraft) bool { return slices.Contains(roles, who) }
	}
	for name, tt := range map[string]struct {
		rule access.Rule
		free func(string, *linkDraft) bool
		want []string
	}{
		"everybody signed in":    {access.AnyOf(access.SignedIn, access.Link("draft", "code")), func(who string, _ *linkDraft) bool { return who != "" }, nil},
		"signed in, a hole":      {access.AnyOf(access.SignedIn, access.Link("draft", "code")), func(string, *linkDraft) bool { return true }, []string{"BROKEN " + visitorGetsIn}},
		"a role":                 {access.AnyOf(access.Roles("admin"), access.Link("draft", "code")), byRole("root"), nil},
		"a role, a hole":         {access.AnyOf(access.Roles("admin"), access.Link("draft", "code")), byRole("root", "ben"), []string{"BROKEN " + roleMissing}},
		"the owner with a role":  {access.AnyOf(access.Owner("draft").WithRole("user"), access.Link("draft", "code")), func(who string, d *linkDraft) bool { return who == d.owner }, nil},
		"the owner, a hole":      {access.AnyOf(access.Owner("draft"), access.Link("draft", "code")), func(who string, _ *linkDraft) bool { return who != "" }, []string{"BROKEN " + foreignObject}},
		"the owner needs a code": {access.AnyOf(access.Owner("draft"), access.Link("draft", "code")), byRole(), []string{"INCONCLUSIVE"}},
	} {
		t.Run(name, func(t *testing.T) {
			a := newLinkApp("query")
			a.free = tt.free
			s := a.spec()
			s.Actors = append(s.Actors, Actor{Name: "root", Role: "admin", Sees: "I am root!", Login: func() (Auth, error) {
				return func(r *http.Request) error { r.AddCookie(&http.Cookie{Name: "session", Value: "root"}); return nil }, nil
			}})
			for i := range 2 {
				s.Actors[i].Role = "user"
			}
			s.Rules[a.read()] = tt.rule
			delete(s.Rules, a.write())
			delete(s.Requests, a.write())
			leaveOutNew(&s, a.write())
			if strings.Contains(name, "with a role") { // root owns nothing here
				o := s.Objects["draft"]
				o.Owners = []string{"anna", "ben"}
				s.Objects["draft"] = o
			}
			r := wantLinks(t, a, s, tt.want...)
			if r.green() && !slices.Contains(r.linkCrossSite, a.read()) {
				t.Errorf("the code was not tried:\n%s", r)
			}
		})
	}
	// The visitor is the only one whom a code lets in.
	a := newLinkApp("query")
	a.rule = access.AnyOf(access.SignedIn, access.Link("draft", "code"))
	a.free = func(who string, _ *linkDraft) bool { return who != "" }
	a.opens = linkFaults["what cannot be read opens it"].opens
	for _, f := range wantLinks(t, a, a.spec(), "BROKEN "+withoutRightCode, "BROKEN "+withoutRightCode).findings {
		if !slices.Equal(f.actors, []string{Anonymous}) {
			t.Errorf("actors: %q", f.actors)
		}
	}
}

// Other attacks also run where nothing but the code lets somebody in.
func TestLinkAndOtherAttacks(t *testing.T) {
	a := newLinkApp("query")
	s := a.spec()
	do := s.Target.do
	s.Target.do = func(r *http.Request) exchange {
		out := do(r)
		if next := r.URL.Query().Get("next"); next != "" && out.status == http.StatusOK && strings.HasPrefix(r.URL.Path, "/drafts") {
			return exchange{status: http.StatusFound, header: http.Header{"Location": {next}, "Cache-Control": {"no-store"}}}
		}
		return out
	}
	wantLinks(t, a, s, "BROKEN "+openRedirect)

	a = newLinkApp("query")
	s = a.spec()
	q := s.Requests[a.write()]
	q.MaxBody = 1 << 10
	s.Requests[a.write()] = q
	wantLinks(t, a, s, "BROKEN "+unlimitedBody)

	// Whoever has the code may not give the draft away.
	a = newLinkApp("query")
	s = a.spec()
	h := a.mux()
	s.Target = Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(w, r)
		if by := r.PostFormValue("by"); by != "" {
			for _, d := range a.drafts {
				if d.is(ptr(r.URL.Query().Get("code"))) {
					d.text += " by " + by
				}
			}
		}
	}))
	q = s.Requests[a.write()]
	q.Extra = []Extra{{Field: "by", Value: "the editor", Read: a.read(), Shows: " by the editor"}}
	s.Requests[a.write()] = q
	wantLinks(t, a, s, "BROKEN "+extraField)
}

func ptr(s string) *string { return &s }

// New can fail at any time. Then the run is not green, and the report does not repeat the error.
func TestLinkWhenNewFails(t *testing.T) {
	failed := 0
	for k := 1; k < 80; k++ {
		a := newLinkApp("query")
		s := a.spec()
		o := s.Objects["draft"]
		n := 0
		o.New = func(owner, marker string) (Params, error) {
			if n++; n == k {
				return nil, fmt.Errorf("no draft %s", hexCode(0))
			}
			return a.create(owner, marker)
		}
		s.Objects["draft"] = o
		delete(s.Rules, a.write())
		delete(s.Requests, a.write())
		leaveOutNew(&s, a.write())
		r := check(s)
		if n < k {
			break
		}
		failed++
		if r.green() || len(r.brokenBy()) > 0 || strings.Contains(r.String(), "no draft") {
			t.Errorf("New failed at call %d:\n%s", k, r)
		}
	}
	if failed < 20 {
		t.Errorf("New failed only %d times", failed)
	}
}

func TestLinkWhenThePageFails(t *testing.T) {
	a := newLinkApp("query")
	a.page = func(w http.ResponseWriter, who string, d *linkDraft) {
		if who != "" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, d.text)
	}
	if r := wantLinks(t, a, a.spec(), "INCONCLUSIVE", "INCONCLUSIVE"); !strings.Contains(r.String(), "a page that somebody who is signed in opens with the code") {
		t.Errorf("another reason:\n%s", r)
	}
	// It works once with a text in Shows, and then never again.
	b := newLinkApp("alone")
	b.page = func(w http.ResponseWriter, _ string, _ *linkDraft) { _, _ = io.WriteString(w, "Welcome") }
	wrong := 0
	b.opens = func(d *linkDraft, sent *string) bool {
		if len(*sent) == 63 {
			if wrong++; wrong > 1 {
				panic("a mistake")
			}
			return true
		}
		return d.is(sent)
	}
	s := b.spec()
	s.Requests[b.read()] = Request{Shows: "Welcome"}
	delete(s.Rules, b.write())
	delete(s.Requests, b.write())
	leaveOutNew(&s, b.write())
	if r := check(s); r.green() || len(r.brokenBy()) > 0 {
		t.Errorf("want no verdict:\n%s", r)
	}
}

// Other parts of the path come from Params and Param.
func TestLinkInALongPath(t *testing.T) {
	for _, taken := range []bool{false, true} {
		a := newLinkApp("path")
		m := a.mux()
		const long = "GET /{lang}/shared/{draft}/{key}"
		m.HandleFunc(long, func(w http.ResponseWriter, r *http.Request) {
			a.show(w, r, func(name string) string { return r.PathValue(map[string]string{"id": "draft", "code": "key"}[name]) })
		})
		s := a.spec()
		if taken {
			m.HandleFunc("GET /{lang}/shared/{draft}/", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "Hello") })
			s.Rules["GET /{lang}/shared/{draft}/"] = access.Public
			s.Requests["GET /{lang}/shared/{draft}/"] = Request{Params: Params{"lang": "en", "draft": "1", Tail: "x/y"}, Shows: "Hello"}
		}
		s.Target, s.Routes = Handler(m), m.Routes()
		s.Rules[long] = a.rule.Param("draft", "draft", "id").Param("key", "draft", "code")
		s.Requests[long] = Request{Params: Params{"lang": "en"}}
		r := check(s)
		if got := a.onlyOn(t, r, long); len(got) > 0 || !slices.Contains(r.linkInPath, long) || slices.Contains(r.linkUntried, long+": an empty code, because that is the address of another route") != taken {
			t.Errorf("found %q:\n%s", got, r)
		}
	}
}

// A form that is opened with the code has a token, and the write needs it.
func TestLinkWithToken(t *testing.T) {
	for _, owner := range []bool{false, true} {
		for _, fault := range []string{"", "what cannot be read opens it"} {
			a := newLinkApp("query")
			if owner {
				ownerToo(a)
			}
			if fault != "" {
				a.opens = linkFaults[fault].opens
			}
			a.page = func(w http.ResponseWriter, who string, d *linkDraft) {
				http.SetCookie(w, &http.Cookie{Name: "form", Value: "t-" + who + d.id})
				_, _ = fmt.Fprintf(w, `%s<input name="token" value="t-%s%s">`, d.text, who, d.id)
			}
			s := a.spec()
			h := a.mux()
			s.Target = Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if c, err := r.Cookie("form"); r.Method == http.MethodPost && (err != nil || c.Value != r.PostFormValue("token")) {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				h.ServeHTTP(w, r)
			}))
			q := s.Requests[a.write()]
			q.Token = Token{Field: "token", From: a.read()}
			s.Requests[a.write()] = q
			want := []string{}
			if fault != "" {
				want = []string{"BROKEN " + withoutRightCode, "BROKEN " + withoutRightCode}
			}
			t.Run(fmt.Sprint(owner, fault), func(t *testing.T) { wantLinks(t, a, s, want...) })
		}
	}
}

// A route that serves every method, and one that needs a second object.
func TestLinkOnOtherRoutes(t *testing.T) {
	a := newLinkApp("query")
	m := a.mux()
	m.Handle("/open/{id}", a.serve(a.show, a.change))
	s := a.spec()
	s.Target, s.Routes = Handler(m), m.Routes()
	s.Rules["GET /open/{id}"], s.Rules["POST /open/{id}"] = a.rule, a.rule
	s.Requests["GET /open/{id}"], s.Requests["POST /open/{id}"] = s.Requests[a.read()], s.Requests[a.write()]
	r := check(s)
	if got := a.onlyOn(t, r, "DELETE /open/{id}", "PATCH /open/{id}", "PUT /open/{id}"); !slices.Equal(got, []string{"BROKEN " + methodNoRule, "BROKEN " + methodNoRule, "BROKEN " + methodNoRule}) {
		t.Errorf("found %q:\n%s", got, r)
	}

	a = newLinkApp("query")
	m = a.mux()
	h := a.serve(a.show, a.change)
	m.HandleFunc("GET /of/{owner}/{id}", func(w http.ResponseWriter, r *http.Request) {
		if d := a.drafts[r.PathValue("id")]; d == nil || r.PathValue("owner") != "x"+d.owner {
			http.NotFound(w, r)
			return
		}
		h.ServeHTTP(w, r)
	})
	s = a.spec()
	s.Target, s.Routes = Handler(m), m.Routes()
	s.Rules["GET /of/{owner}/{id}"] = a.rule.Param("owner", "user", "x")
	s.Requests["GET /of/{owner}/{id}"] = s.Requests[a.read()]
	s.Objects["user"] = Object{New: func(owner, _ string) (Params, error) { return Params{"x": "x" + owner}, nil }}
	if r := check(s); !r.green() || !slices.Contains(r.linkCrossSite, "GET /of/{owner}/{id}") {
		t.Errorf("two objects:\n%s", r)
	}
}

func TestLinkOverTheNetwork(t *testing.T) {
	for _, where := range []string{"query", "header", "path"} {
		for _, fault := range []string{"", "what cannot be read opens it"} {
			a := newLinkApp(where)
			want := []string{}
			if fault != "" {
				a.opens, want = linkFaults[fault].opens, []string{"BROKEN " + withoutRightCode, "BROKEN " + withoutRightCode}
			}
			s := a.spec()
			server := httptest.NewServer(a.mux())
			s.Target = Loopback(server.URL)
			wantLinks(t, a, s, want...)
			server.Close()
		}
	}
	// It breaks off when it gets a wrong code.
	a := newLinkApp("path")
	a.refuse = func(http.ResponseWriter, *http.Request, *linkDraft) { panic(http.ErrAbortHandler) }
	server := httptest.NewServer(a.mux())
	defer server.Close()
	s := a.spec()
	s.Target = Loopback(server.URL)
	r := check(s)
	a.noCodes(t, r.String())
	if len(r.brokenBy()) > 0 || r.count(inconclusive) == 0 {
		t.Errorf("want no verdict:\n%s", r)
	}
}

func init() {
	add := func(name string, green bool, want, not []string, run func(*testing.T)) {
		c := proofCases["no proofs"] // for its type
		c.run, c.green, c.want, c.not = run, green, want, not
		proofCases[name] = c
	}
	const read, write = "GET /drafts/{id}", "POST /drafts/{id}"
	proving := func(proofs ...Proof) func(*testing.T) {
		return func(t *testing.T) {
			ProveRoutes(t, func(_ *testing.T, off string) Spec {
				a, tr := newLinkApp("query"), &Trace{}
				switch off {
				case "code":
					a.opens = func(d *linkDraft, sent *string) bool {
						if d.is(sent) {
							return true
						}
						tr.Ran("code")
						return linkFaults["what cannot be read opens it"].opens(d, sent)
					}
				case "belongs":
					liveCode(a)
					live := a.opens
					a.opens = func(d *linkDraft, sent *string) bool { tr.Ran("belongs"); return live(d, sent) }
				case "hidden":
					a.refuse = func(w http.ResponseWriter, r *http.Request, d *linkDraft) {
						if d != nil {
							tr.Ran("hidden")
							w.WriteHeader(http.StatusForbidden)
							return
						}
						http.NotFound(w, r)
					}
				}
				s := a.spec()
				s.Trace = tr
				return s
			}, proofs...)
		}
	}
	rest := Proof{Unproven: "not what this case is about", Routes: []string{"GET /me", "GET /mine/{id}"}}
	both := []string{read, write}
	add("link", true, []string{"\nGUARDED  code:", withoutRightCode + "  " + read, "\nGUARDED  belongs:", foreignCode + "  " + write, "\nGUARDED  hidden:", foreignShows + "  " + read},
		[]string{"UNGUARDED", "UNPROVEN"}, proving(Proof{Defence: "code", Routes: both, Runs: []string{"code"}},
			Proof{Defence: "belongs", Routes: both, Runs: []string{"belongs"}}, Proof{Defence: "hidden", Routes: both, Runs: []string{"hidden"}}, rest))
	add("link, no Runs", false, []string{`Add it to the Proof:  Runs: []string{"code"}`}, []string{"\nGUARDED"}, proving(Proof{Defence: "code", Routes: both}, rest))
	add("link, nothing taken out", false, []string{"UNGUARDED  nothing:", read}, []string{"\nGUARDED"}, proving(Proof{Defence: "nothing", Routes: both}, rest))
	add("link, without a proof", false, []string{"UNPROVEN", `"` + write + `"`}, []string{"UNGUARDED"}, proving(Proof{Defence: "code", Routes: []string{read}, Runs: []string{"code"}}, rest))
}

// A text that is no secret stands before the code. The application may ignore it, so the finding says what to do.
func TestLinkTitleBeforeCode(t *testing.T) {
	const advice = "let New return that part under another name"
	for name, both := range map[string]bool{"only the title": false, "the code too": true} {
		a := newLinkApp("query", func(a *linkApp) {
			a.make = func(n int) string { return []string{"red-", "blue-"}[n%2] + hexCode(0) }
			a.opens = func(d *linkDraft, sent *string) bool {
				if sent == nil || *sent == "" {
					return false
				}
				_, code, _ := strings.Cut(*sent, "-")
				_, right, _ := strings.Cut(d.code, "-")
				return code == right || both && len(code) == len(right) && code[:4] == right[:4]
			}
		})
		r := check(a.spec())
		if r.count(broken) == 0 || strings.Contains(r.String(), advice) == both {
			t.Errorf("%s: got\n%s", name, r)
		}
	}
}
