package attack

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
)

// withVersions wants the current version of a document in If-Match, and a
// format in the query, on every route of the documents.
func withVersions(checkOwner bool) Spec {
	a := newTiny().withDocs(checkOwner)
	s := docsSpec(a)
	version := map[string]string{}
	inner := s.Target
	s.Target = Target{do: func(r *http.Request) exchange {
		if !strings.Contains(r.URL.Path, "/docs/") {
			return inner.do(r)
		}
		if r.URL.Query().Get("format") != "text & more" {
			return exchange{status: http.StatusBadRequest}
		}
		_, exists := a.docs[strings.Replace(strings.TrimPrefix(r.URL.Path, "/spaces/"), "/docs/", "/", 1)]
		parts := strings.Split(r.URL.Path, "/")
		if v := version[parts[4]]; r.Method == "PUT" && exists && (parts[2] == who(r) || !checkOwner) && r.Header.Get("If-Match") != `"`+v+`"` {
			return exchange{status: http.StatusPreconditionFailed}
		}
		return inner.do(r)
	}}
	o := s.Objects["doc"]
	create := o.New
	o.New = func(owner, marker string) (Params, error) {
		p, err := create(owner, marker)
		p["version"] = "v" + p["n"]
		version[p["n"]] = p["version"]
		return p, err
	}
	s.Objects["doc"] = o
	query := map[string]string{"format": "text & more"}
	s.Requests[getDoc] = Request{Query: query}
	s.Requests[putDoc] = Request{Query: query, Header: map[string]string{"If-Match": `"{version}"`}, Body: s.Requests[putDoc].Body}
	return s
}

func TestHeaderAndQuery(t *testing.T) {
	wantGreen(t, withVersions(true))
	if r := check(withVersions(false)); len(r.brokenBy()) != 2 || r.count(inconclusive) != 0 {
		t.Errorf("want both routes broken, got:\n%s", r)
	}
}

// The value of the header must not show up in a report.
const headerValue = "value-of-a-header"

func TestHeaderMistakes(t *testing.T) {
	tests := map[string]struct {
		request Request
		want    string
	}{
		"cookie":           {Request{Header: map[string]string{"cookie": headerValue}}, "Header cannot set Cookie"},
		"authorization":    {Request{Header: map[string]string{"AUTHORIZATION": headerValue}}, "Header cannot set Authorization"},
		"host":             {Request{Header: map[string]string{"Host": headerValue}}, "Header cannot set Host"},
		"bad name":         {Request{Header: map[string]string{"X Y": headerValue}}, "a name in Header is not valid"},
		"line break":       {Request{Header: map[string]string{"X-Y": headerValue + "\r\nX-Z: 1"}}, "the value of the header X-Y is not valid"},
		"unknown key":      {Request{Header: map[string]string{"X-Y": headerValue + "{version}"}}, "nothing fills {version}"},
		"unknown in query": {Request{Query: map[string]string{"q": headerValue + "{version}"}}, "nothing fills {version}"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			sent := false
			s := oneRoute("GET /report", access.SignedIn, func(http.ResponseWriter, *http.Request) { sent = true })
			s.Requests["GET /report"] = tt.request
			wantOnly(t, s, inconclusive, tt.want)
			if sent {
				t.Error("the request was sent all the same")
			}
			if strings.Contains(check(s).String(), headerValue) {
				t.Error("the report shows the value")
			}
		})
	}
}

func TestHeaderValues(t *testing.T) {
	var got http.Header
	var query url.Values
	s := oneRoute("POST /report", access.SignedIn, func(w http.ResponseWriter, r *http.Request) {
		got, query = r.Header, r.URL.Query()
		_, _ = io.WriteString(w, "done")
	})
	s.Requests["POST /report"] = Request{
		Params: Params{"key": "a&b"}, Shows: "done",
		Header: map[string]string{"X-Json": `{"a":1}`, "X-Key": "{key}{key}", "X-Mark": Marker},
		Query:  map[string]string{"q": "{key}", "m": Marker},
	}
	s.Rules["POST /report"] = access.Public
	wantGreen(t, s)
	if got.Get("X-Json") != `{"a":1}` || got.Get("X-Key") != "a&ba&b" || query.Get("q") != "a&b" {
		t.Errorf("got %v %v", got, query)
	}
	if m := query.Get("m"); !strings.HasPrefix(m, "ghx") || got.Get("X-Mark") != m {
		t.Errorf("the marker was not replaced: %v %v", got, query)
	}
}

func TestAuthWinsOverHeader(t *testing.T) {
	seen := map[string]bool{}
	s := oneRoute("GET /report", access.SignedIn, func(w http.ResponseWriter, r *http.Request) { seen[who(r)] = true })
	s.Requests["GET /report"] = Request{Header: map[string]string{"X-User": "nobody"}}
	check(s)
	for _, name := range []string{"anna", "ben", "root", "nobody"} { // nobody is the anonymous visitor
		if !seen[name] {
			t.Errorf("%s was not seen", name)
		}
	}
}

// The object is named only in the query, and the refusal repeats it.
func TestObjectInQuery(t *testing.T) {
	for _, bad := range []bool{false, true} {
		a := newTiny()
		a.HandleFunc("GET /doc", a.in(func(w http.ResponseWriter, r *http.Request) {
			key := r.URL.Query().Get("key")
			text, ok := a.docs[key]
			if !ok || !bad && !strings.HasPrefix(key, who(r)+"/") {
				w.WriteHeader(http.StatusNotFound)
				_, _ = fmt.Fprintf(w, "no document %s", key)
				return
			}
			_, _ = io.WriteString(w, text)
		}))
		s := a.spec()
		s.Rules["GET /doc"] = access.Owner("doc")
		s.Requests["GET /doc"] = Request{Query: map[string]string{"key": "{...}"}}
		o := s.Objects["doc"]
		o.Read = "GET /doc"
		s.Objects["doc"] = o
		if bad {
			wantOnly(t, s, broken, "GET /doc: somebody gets at an object of another user")
		} else {
			wantGreen(t, s)
		}
	}
}

// The login page gets the whole address of the request, with its query.
func TestLoginRedirectWithOwnQuery(t *testing.T) {
	for next, green := range map[string]bool{"/report?a=1&b=2": true, "/report?a=1": false, "/other?a=1&b=2": false} {
		a := newTiny()
		signIn := func(w http.ResponseWriter, r *http.Request, next string) {
			http.Redirect(w, r, "/login?next="+url.QueryEscape(next), http.StatusSeeOther)
		}
		a.HandleFunc("GET /home", func(w http.ResponseWriter, r *http.Request) {
			if who(r) == "" {
				signIn(w, r, "/home")
				return
			}
			_, _ = fmt.Fprintf(w, "I am %s!", who(r))
		})
		a.HandleFunc("GET /report", rootOnly(func(w http.ResponseWriter, r *http.Request) { signIn(w, r, next) }))
		s := a.spec()
		s.LoginCheck, s.Routes = "GET /home", []string{"GET /report"}
		s.Rules = access.Rules{"GET /report": access.Roles("admin")}
		s.Requests["GET /report"] = Request{Query: map[string]string{"b": "2", "a": "1"}}
		if green {
			wantGreen(t, s)
		} else {
			wantOnly(t, s, inconclusive, "cannot tell success from refusal")
		}
	}
}

// One finding for all routes without a rule, to be copied into Rules.
func TestMissingRulesAreOneFinding(t *testing.T) {
	a := newTiny()
	for _, p := range []string{"GET /b", "POST /a", "/c", "GET /d"} {
		a.HandleFunc(p, http.NotFound)
	}
	s := a.spec()
	s.Rules["GET /d"] = access.Rule{} // copied, but not decided
	want := `BROKEN  GHX-RULE-01  4 routes have no rule that says who may use them [CWE-862]
  evidence: Rules has no entry for them, or one that grants nothing; copy the lines and replace access.Rule{}

	"POST /a": access.Rule{},
	"GET /b": access.Rule{},
	// "/c" serves every method: write one entry for each, such as "GET /c"
	"GET /d": access.Rule{},
`
	wantOnly(t, s, broken, want)
	if len(check(s).brokenBy()) != 0 {
		t.Error("a gap in the rules must not count as a successful attack")
	}
}
