package attack

import (
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
)

// The ordinary request has a usual parameter already. Only one that led somewhere gets another value.
func TestRedirectThere(t *testing.T) {
	const enter = "POST /enter"
	anywhere := func(string) bool { return true }
	form := func(kv ...string) Request {
		v := url.Values{}
		for i := 0; i < len(kv); i += 2 {
			v.Set(kv[i], kv[i+1])
		}
		return Request{Body: Form(v)}
	}
	with := func(q Request, in ...string) Request { q.RedirectIn = in; return q }
	to := func(w http.ResponseWriter, where string) {
		w.Header().Set("Location", where)
		w.WriteHeader(http.StatusSeeOther)
	}
	fixed := func(where string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { to(w, where) }
	}
	held := map[string]int{}
	for name, tt := range map[string]struct {
		q       Request
		page    http.HandlerFunc
		want    string
		listed  []string // not tried
		unknown bool     // all were tried, and none did anything
		kept    string   // this parameter always has its value
	}{
		"a form":                     {form("name", "anna", "next", "/me"), going(anywhere), openRedirect, nil, false, "name"},
		"the query":                  {Request{Query: map[string]string{"next": "/me"}}, going(anywhere), openRedirect, nil, false, ""},
		"with the host":              {form("next", "http://localhost/me"), going(anywhere), openRedirect, nil, false, ""},
		"with a key":                 {Request{Body: form("next", "/{n}").Body, Params: Params{"n": "me"}}, going(anywhere), openRedirect, nil, false, ""},
		"checked":                    {form("next", "/me"), going(here), "", nil, false, ""},
		"checked, and no other page": {form("next", "/me"), going(func(s string) bool { return s == "/me" }), "", nil, true, ""},
		"it is named":                {with(form("next", "/me"), "next"), going(anywhere), openRedirect, nil, false, ""},
		// Nothing shows that these say where to go.
		"somebody":           {form("to", "ben"), fixed("/me"), "", []string{enter + ": to"}, false, "to"},
		"another page":       {form("target", "/docs/7"), fixed("/me"), "", []string{enter + ": target"}, false, "target"},
		"a foreign page":     {form("url", "https://partner.example/me"), fixed("/me"), "", []string{enter + ": url"}, false, "url"},
		"two of them":        {form("to", "ben", "back", "7"), fixed("/me"), "", []string{enter + ": to", enter + ": back"}, false, "to"},
		"it does not go on":  {form("to", "/me"), func(http.ResponseWriter, *http.Request) {}, "", nil, false, "to"},
		"by chance the same": {form("next", "/me"), fixed("/me"), "", nil, true, ""},
		// Nobody asked for this, so an error is none that must be repaired.
		"an error for other pages": {form("next", "/me"), func(w http.ResponseWriter, r *http.Request) {
			if r.FormValue("next") != "/me" {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			to(w, "/me")
		}, "", []string{enter + ": next"}, false, ""},
		"an error for some, and a hole": {form("next", "/me"), func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.FormValue("next"), "\t") {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			to(w, r.FormValue("next"))
		}, openRedirect, nil, false, ""},
		// A check of this one does not hide another one.
		"strict, and another is open": {form("next", "/me"), func(w http.ResponseWriter, r *http.Request) {
			switch next := r.FormValue("next"); {
			case next != "/me":
				w.WriteHeader(http.StatusBadRequest)
			case r.FormValue("url") != "":
				to(w, r.FormValue("url"))
			default:
				to(w, next)
			}
		}, openRedirect, nil, false, ""},
		"only foreign pages": {form("next", "/me"), func(w http.ResponseWriter, r *http.Request) {
			if next := r.FormValue("next"); next == "/me" || !strings.HasPrefix(next, "/") {
				to(w, next)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}, openRedirect, nil, false, ""},
	} {
		changed, plain := false, 0
		s := oneRoute(enter, access.Public, func(w http.ResponseWriter, r *http.Request) {
			if tt.kept != "" && r.FormValue(tt.kept) != tt.q.textOf(tt.kept, outcome{}, false) {
				changed = true
			}
			if u, err := url.Parse(r.FormValue("next")); err == nil && u.User == nil && u.Scheme == "https" && u.Host != "" && !strings.HasPrefix(u.Host, "localhost") {
				plain++
			}
			tt.page(w, r)
		})
		s.Requests[enter] = tt.q
		r := check(s)
		if idsOf(r) != tt.want || !slices.Equal(r.redirectThere, tt.listed) || slices.Contains(r.redirectUnknown, enter) != tt.unknown || len(r.redirectNamed) > 0 {
			t.Errorf("%s: want %q, %q and %v, got:\n%s", name, tt.want, tt.listed, tt.unknown, r)
		}
		if changed {
			t.Errorf("%s: %s had another value", name, tt.kept)
		}
		if name == "it is named" && plain != 1 {
			t.Errorf("%s: a foreign page was tried %d times", name, plain)
		}
		held[name] = r.heldOn[enter]
		// The same words are for one that was tried and led to an error, so they must not say that none was tried.
		const says = "already has a usual parameter that may say\nwhere to go. Another address in it was not tried, or led to an error: the request may\nneed its value."
		if text := r.String(); strings.Contains(text, says) != (tt.listed != nil) || strings.Contains(text, "ordinary request already has") != (tt.listed != nil) {
			t.Errorf("%s: the report says something else:\n%s", name, r)
		}
	}
	if held["checked"] != held["by chance the same"]+1 {
		t.Errorf("a check that refused foreign pages is held once more than none: %v", held)
	}
}

// A field of JSON, a page that leads on only who is signed in, and one name in RedirectIn that does nothing.
func TestRedirectThereElsewhere(t *testing.T) {
	const start = "GET /start"
	s := oneRoute(start, access.Public, func(w http.ResponseWriter, r *http.Request) {
		if who(r) == "" {
			_, _ = io.WriteString(w, "please sign in")
			return
		}
		going(func(string) bool { return true })(w, r)
	})
	s.Requests[start] = Request{Query: map[string]string{"next": "/me"}}
	if r := check(s); idsOf(r) != openRedirect || !strings.Contains(r.String(), "GET /start as anna, with ") {
		t.Errorf("signed in: got:\n%s", r)
	}

	s = oneRoute(start, access.SignedIn, newTiny().in(going(here)))
	s.Requests[start] = Request{Query: map[string]string{"next": "/me"}, RedirectIn: []string{"whoin"}}
	if r := check(s); !r.green() || !slices.Equal(r.redirectNamed, []string{start}) || len(r.redirectThere) > 0 {
		t.Errorf("a wrong name in RedirectIn: got:\n%s", r)
	}

	s = oneRoute(start, access.SignedIn, newTiny().in(going(func(string) bool { return true })))
	s.Requests[start] = Request{Query: map[string]string{"next": "/me"}, RedirectIn: []string{"whoin"}}
	if r := check(s); idsOf(r) != openRedirect || len(r.redirectNamed) > 0 { // the finding says more
		t.Errorf("a wrong name in RedirectIn, and a hole: got:\n%s", r)
	}

	s = oneRoute("POST /enter", access.Public, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "/me")
		w.WriteHeader(http.StatusSeeOther)
	})
	s.Requests["POST /enter"] = Request{Body: JSON(map[string]any{"To": "ben", "next": 7})}
	if r := check(s); !r.green() || !slices.Equal(r.redirectThere, []string{"POST /enter: next, in the JSON body", "POST /enter: to, in the JSON body"}) {
		t.Errorf("JSON: got:\n%s", r)
	}
}
