package attack

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// logbook is the log of an application under test.
type logbook struct {
	mu   sync.Mutex
	text []byte
}

func (l *logbook) add(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.text = fmt.Appendf(l.text, format, args...)
}

func (l *logbook) read() ([]byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.text), nil
}

func (l *logbook) empty() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.text = nil
}

// logging writes a line for each request, and what more returns for it.
func (l *logbook) logging(s *Spec, more func(r *http.Request, answer http.Header) string) {
	do := s.Target.do
	s.Log = l.read
	s.Target.do = func(r *http.Request) exchange {
		var form url.Values
		if r.Header.Get("Content-Type") == formType {
			body, _ := io.ReadAll(r.Body)
			form, _ = url.ParseQuery(string(body))
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		out := do(r)
		text := ""
		if more != nil {
			r.PostForm = form
			text = more(r, out.header)
		}
		l.add("%s %s %d %s\n", r.Method, r.URL.Path, out.status, text)
		return out
	}
}

func logFindings(r *report) []string {
	var out []string
	for _, f := range r.findings {
		if f.id == secretInLog {
			out = append(out, f.what...)
		}
	}
	slices.Sort(out)
	return out
}

func sessionOf(r *http.Request) string {
	c, err := r.Cookie("session")
	if err != nil {
		return ""
	}
	return c.Value
}

func TestLog(t *testing.T) {
	for kind, token := range bothKinds {
		// A log without secrets.
		a, l := newLoginApp(t, token), &logbook{}
		s := a.spec()
		l.logging(&s, nil)
		r := check(s)
		what := map[bool]string{false: "cookie session", true: "header Authorization"}[token]
		if !r.green() || !slices.Equal(r.logLooked, []string{what}) ||
			!strings.Contains(r.String(), "\nLooked for these in the log, whole and in the usual forms. A part of one, and other\nplaces such as a file or another service, were not looked at:\n  "+what+"\n\n") {
			t.Errorf("%s: a log without secrets:\n%s", kind, r)
		}
		s = newLoginApp(t, token).spec()
		if without := check(s); without.held+1 != r.held || slices.Contains(r.notTried, secretInLog) || !slices.Contains(without.notTried, secretInLog) {
			t.Errorf("%s: %d checks, and %d without a log", kind, r.held, without.held)
		}

		// What the application gets, and what it makes of it. A token stands there without the scheme.
		for name, write := range map[string]func(string) string{
			"as it is":  func(v string) string { return "login=" + v },
			"in JSON":   func(v string) string { b, _ := json.Marshal(map[string]string{"login": v}); return string(b) },
			"in Base64": func(v string) string { return base64.StdEncoding.EncodeToString([]byte(v)) },
			"in hex":    func(v string) string { return hex.EncodeToString([]byte(v)) },
			"its header": func(v string) string {
				return fmt.Sprintf("%q", http.Header{"Authorization": {"Bearer " + v}, "Cookie": {"session=" + v}})
			},
		} {
			a, l := newLoginApp(t, token), &logbook{}
			s := a.spec()
			l.logging(&s, func(r *http.Request, _ http.Header) string { return write(a.secretOf(r)) })
			r := check(s)
			if got := logFindings(r); !slices.Equal(got, []string{what}) || len(r.findings) != 1 || r.findings[0].route != account ||
				r.findings[0].evidence != "the log has the "+what+", which an attack sent or got" {
				t.Errorf("%s %s: got %q:\n%s", kind, name, got, r)
			}
			a.noSecrets(t, r)
			for _, secret := range a.secrets {
				if strings.Contains(r.String(), write(secret)) {
					t.Fatalf("%s %s: the report shows the login in another form:\n%s", kind, name, r)
				}
			}
		}

		// A hash, or a part, is how a log may name a login.
		for name, write := range map[string]func(string) string{
			"hash":  func(v string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(v))) },
			"begin": func(v string) string { return v[:min(len(v), shortestSecret-1)] + "..." },
		} {
			a, l := newLoginApp(t, token), &logbook{}
			s := a.spec()
			l.logging(&s, func(r *http.Request, _ http.Header) string { return write(a.secretOf(r)) })
			if r := check(s); !r.green() {
				t.Errorf("%s %s:\n%s", kind, name, r)
			}
		}
	}
}

// Every usual way to write a text with special characters is found, and no part of it.
func TestLogForms(t *testing.T) {
	const secret = "p\"w\\d <ö>&/+=%zz 7'"
	noEscape := func(v string) string {
		var b strings.Builder
		e := json.NewEncoder(&b)
		e.SetEscapeHTML(false)
		_ = e.Encode(v)
		return b.String()
	}
	inJSON := func(v string) string { b, _ := json.Marshal(v); return string(b) }
	look := map[string][]string{"password": {secret}}
	for name, text := range map[string]string{
		"plain": secret, "JSON": inJSON(secret), "JSON without HTML": noEscape(secret), "Go": fmt.Sprintf("%q", secret),
		"query": url.QueryEscape(secret), "path": url.PathEscape(secret), "HTML": html.EscapeString(secret),
		"JSON in JSON": inJSON(inJSON(secret)), "JSON without HTML in JSON": inJSON(noEscape(secret)), "twice without HTML": noEscape(noEscape(secret)),
		"Base64": base64.StdEncoding.EncodeToString([]byte(secret)), "Base64 for URLs": base64.RawURLEncoding.EncodeToString([]byte(secret)),
		"hex": hex.EncodeToString([]byte(secret)), "HEX": fmt.Sprintf("%X", secret),
	} {
		if got := find([]byte("before "+text+" after"), look); got["password"] == "" {
			t.Errorf("%s: %s is not found", name, text)
		}
		if got := find([]byte(text[:len(text)-12]), look); len(got) > 0 {
			t.Errorf("%s: a part of it is found", name)
		}
	}
	// A cookie with an escape, which the application logs as it reads it.
	if got := find([]byte("login a/b+c=d/e+f=g"), map[string][]string{"cookie x": {"a%2Fb%2Bc%3Dd%2Fe%2Bf%3Dg"}}); got["cookie x"] != "decoded" {
		t.Errorf("got %q", got)
	}
	// The same beginning is not enough, and each kind is found for itself.
	got := find([]byte("x 0123456789ab-two y 0123456789ab-three"), map[string][]string{"a": {"0123456789ab-one"}, "b": {"0123456789ab-two"}, "c": {"0123456789ab-three"}})
	if !maps.Equal(got, map[string]string{"b": "as it is", "c": "as it is"}) {
		t.Errorf("got %q", got)
	}
	if got := find(nil, look); len(got) > 0 {
		t.Errorf("got %q", got)
	}
}

// Secrets that only one attack sends or gets, up to the very last one.
func TestLogOfEachAttack(t *testing.T) {
	const wrong = "password"
	form := func(more func(a *formApp, r *http.Request, answer http.Header) string) func(*testing.T, *logbook) Spec {
		return func(t *testing.T, l *logbook) Spec {
			a := newFormApp(t, false)
			a.csrf = "session"
			s := a.spec()
			l.logging(&s, func(r *http.Request, h http.Header) string { return more(a, r, h) })
			return s
		}
	}
	login := func(more func(a *loginApp, r *http.Request, answer http.Header) string) func(*testing.T, *logbook) Spec {
		return func(t *testing.T, l *logbook) Spec {
			a := newLoginApp(t, false)
			s := a.spec()
			l.logging(&s, func(r *http.Request, h http.Header) string { return more(a, r, h) })
			return s
		}
	}
	for name, tt := range map[string]struct {
		spec func(*testing.T, *logbook) Spec
		want string
	}{
		"the right password": {form(func(_ *formApp, r *http.Request, _ http.Header) string {
			if v := r.PostForm.Get("password"); v == rightWord {
				return v
			}
			return ""
		}), wrong},
		"only wrong passwords": {form(func(_ *formApp, r *http.Request, _ http.Header) string {
			if v := r.PostForm.Get("password"); v != rightWord {
				return v
			}
			return ""
		}), wrong},
		"the CSRF token": {form(func(_ *formApp, r *http.Request, _ http.Header) string { return r.PostForm.Get("csrf") }), "CSRF token"},
		"the cookie that the login sets": {form(func(a *formApp, r *http.Request, h http.Header) string {
			if r.Method == "POST" && r.URL.Path == "/login" {
				return strings.Join(h["Set-Cookie"], "; ")
			}
			return ""
		}), "cookie session"},
		"only the login of the new user": {login(func(a *loginApp, r *http.Request, _ http.Header) string {
			if secret := a.secretOf(r); strings.HasPrefix(a.sessions[secret].Sub, "ghx") {
				return secret
			}
			return ""
		}), "cookie session"},
		"only a login that is over": {login(func(a *loginApp, r *http.Request, _ http.Header) string {
			if secret := a.secretOf(r); a.ended[secret] {
				return secret
			}
			return ""
		}), "cookie session"},
		"the cookie that the logout sets": {login(func(_ *loginApp, r *http.Request, h http.Header) string {
			if r.URL.Path != "/logout" {
				return ""
			}
			next := newMarker()
			h.Add("Set-Cookie", "session="+next)
			return next
		}), "cookie session"},
		"only the cookies that answers in a race set": {func(_ *testing.T, l *logbook) Spec {
			a := newTicketApp(true)
			s := a.spec()
			withCookie(&s, func(name string) string { return "session-of-" + name + "-0123456789" })
			l.logging(&s, func(r *http.Request, h http.Header) string {
				a.mu.Lock()
				defer a.mu.Unlock()
				if a.events < 3 || !strings.HasPrefix(r.URL.Path, "/events/e") {
					return ""
				}
				next := newMarker()
				h.Add("Set-Cookie", "session="+next)
				return next
			})
			return s
		}, "cookie session"},
		"only an invented login": {login(func(a *loginApp, r *http.Request, _ http.Header) string {
			if secret := a.secretOf(r); !slices.Contains(a.secrets, secret) {
				return secret
			}
			return ""
		}), "cookie session"},
		"the code of a link": {func(_ *testing.T, l *logbook) Spec {
			s := newLinkApp("query").spec()
			l.logging(&s, func(r *http.Request, _ http.Header) string { return r.URL.RawQuery })
			return s
		}, "code of the object draft"},
	} {
		t.Run(name, func(t *testing.T) {
			l := &logbook{}
			r := check(tt.spec(t, l))
			if got := logFindings(r); !slices.Equal(got, []string{tt.want}) {
				t.Errorf("got %q, want %q:\n%s", got, tt.want, r)
			}
			if strings.Contains(r.String(), rightWord) {
				t.Errorf("the report shows the password:\n%s", r)
			}
		})
	}
}

// withCookie gives each actor a cookie, too.
func withCookie(s *Spec, value func(name string) string) {
	for i := range s.Actors {
		login, name := s.Actors[i].Login, s.Actors[i].Name
		s.Actors[i].Login = func() (Auth, error) {
			auth, err := login()
			return func(r *http.Request) error {
				r.AddCookie(&http.Cookie{Name: "session", Value: value(name)})
				return auth(r)
			}, err
		}
	}
}

// What stands in the place of a cookie that is removed is no login.
func TestLogRemovedCookie(t *testing.T) {
	a, l := newLoginApp(t, false), &logbook{}
	s := a.spec()
	l.logging(&s, func(r *http.Request, h http.Header) string {
		if r.URL.Path == "/logout" {
			h.Add("Set-Cookie", "session=removed-by-logout; Max-Age=0")
		}
		return strings.Join(h["Set-Cookie"], "; ")
	})
	if r := check(s); !r.green() {
		t.Errorf("got:\n%s", r)
	}
}

// The text in Sees is no secret, also if Auth sends it, for example as the address of the user.
func TestLogSees(t *testing.T) {
	a, l := newLoginApp(t, false), &logbook{}
	s := a.spec()
	for i := range s.Actors {
		login, sees := s.Actors[i].Login, s.Actors[i].Sees
		s.Actors[i].Login = func() (Auth, error) {
			auth, err := login()
			return func(r *http.Request) error { r.Header.Set("X-Email", sees); return auth(r) }, err
		}
	}
	l.logging(&s, func(r *http.Request, _ http.Header) string { return r.Header.Get("X-Email") })
	if r := check(s); !r.green() || !slices.Equal(r.logPublic, []string{"header X-Email"}) || !strings.Contains(r.String(), "the Sees of one:\n  header X-Email\n") {
		t.Errorf("got:\n%s", r)
	}
}

// What a login is made of comes from Auth: cookies, headers, parameters, and a name with a password.
func TestLogCredentials(t *testing.T) {
	withAuth := func(auth func(name string) Auth, more func(*http.Request) string) *report {
		l := &logbook{}
		a := newTiny()
		s := a.spec()
		for i := range s.Actors {
			name := s.Actors[i].Name
			s.Actors[i].Login = func() (Auth, error) {
				return func(r *http.Request) error { r.Header.Set("X-User", name); return auth(name)(r) }, nil
			}
		}
		l.logging(&s, func(r *http.Request, _ http.Header) string { return more(r) })
		return check(s)
	}
	key := func(name string) string { return "key-of-" + name + "-0123456789" }
	for name, tt := range map[string]struct {
		auth func(name string) Auth
		log  func(*http.Request) string
		want []string
		line string
	}{
		"header": {func(n string) Auth {
			return func(r *http.Request) error { r.Header.Set("X-Api-Key", key(n)); return nil }
		},
			func(r *http.Request) string { return r.Header.Get("X-Api-Key") }, []string{"header X-Api-Key"}, ""},
		"parameter": {func(n string) Auth {
			return func(r *http.Request) error { r.URL.RawQuery = url.Values{"key": {key(n)}}.Encode(); return nil }
		}, func(r *http.Request) string { return r.URL.RawQuery }, []string{"parameter key"}, ""},
		"password": {func(n string) Auth { return func(r *http.Request) error { r.SetBasicAuth(n, key(n)); return nil } },
			func(r *http.Request) string { _, p, _ := r.BasicAuth(); return p }, []string{"password in the header Authorization"}, ""},
		"name and password": {func(n string) Auth { return func(r *http.Request) error { r.SetBasicAuth(n, key(n)); return nil } },
			func(r *http.Request) string { return r.Header.Get("Authorization") }, []string{"header Authorization"}, ""},
		// A password for the whole test system, as a proxy may ask for it, is still one.
		"one password for all": {func(string) Auth {
			return func(r *http.Request) error { r.SetBasicAuth("team", key("all")); return nil }
		},
			func(r *http.Request) string { return r.Header.Get("Authorization") }, []string{"header Authorization"}, ""},
		"no secret, such as a tenant": {func(n string) Auth {
			return func(r *http.Request) error { r.Header.Set("X-Tenant-Id", "tenant-number-"+n); return nil }
		}, func(r *http.Request) string { return r.Header.Get("X-Tenant-Id") }, []string{"header X-Tenant-Id"},
			"If Auth adds it and it is no secret, such as the number of a tenant, accept it with an Exception\n"},
		"short": {func(n string) Auth {
			return func(r *http.Request) error { r.Header.Set("X-Api-Key", "12345678-"+n[:2]); return nil }
		},
			func(r *http.Request) string { return r.Header.Get("X-Api-Key") }, nil, "Not looked for in the log, because these are shorter than 12 characters in this test:\n  header X-Api-Key\n"},
		"the same for all": {func(string) Auth {
			return func(r *http.Request) error { r.Header.Set("X-Client", "the-app-of-all-1.2.3"); return nil }
		}, func(r *http.Request) string { return r.Header.Get("X-Client") }, nil, "because several users have the same, or it is the name or\nthe Sees of one:\n"},
		"no login": {func(string) Auth {
			return func(r *http.Request) error { r.Header.Set("Accept-Language", "hu-HU, hu;q=0.9"); return nil }
		}, func(r *http.Request) string { return r.Header.Get("Accept-Language") }, nil, ""},
	} {
		r := withAuth(tt.auth, tt.log)
		if got := logFindings(r); !slices.Equal(got, tt.want) || !strings.Contains(r.String(), tt.line) {
			t.Errorf("%s: got %q:\n%s", name, got, r)
		}
		if len(tt.want) == 0 && (!strings.Contains(r.String(), "there is no secret to look for in the log") || r.green()) {
			t.Errorf("%s: nothing was looked for, and nothing says so:\n%s", name, r)
		}
	}
}

// A log that says nothing is never green.
func TestLogInconclusive(t *testing.T) {
	for name, tt := range map[string]struct {
		change func(l *logbook, s *Spec)
		title  string
		reason string
	}{
		"empty":           {func(_ *logbook, s *Spec) { s.Log = func() ([]byte, error) { return nil, nil } }, "nothing was written to the log", "before the attacks and after them"},
		"of another time": {func(_ *logbook, s *Spec) { s.Log = func() ([]byte, error) { return []byte("started\n"), nil } }, "nothing was written to the log", "let Log flush that first"},
		"error":           {func(_ *logbook, s *Spec) { s.Log = func() ([]byte, error) { return nil, errors.New("hunter2") } }, "the log could not be read", "Log returned an error of type *errors.errorString"},
		"panic":           {func(_ *logbook, s *Spec) { s.Log = func() ([]byte, error) { panic("hunter2") } }, "the log could not be read", "Log panicked with a string"},
		"error at the end": {func(l *logbook, s *Spec) {
			n := 0
			s.Log = func() ([]byte, error) {
				if n++; n > 3 {
					return nil, errors.New("hunter2")
				}
				return l.read()
			}
		}, "the log could not be read", "Log returned an error of type"},
		"shorter at the end": {func(l *logbook, s *Spec) {
			n := 0
			s.Log = func() ([]byte, error) {
				b, err := l.read()
				if n++; n > 3 {
					b = b[:20]
				}
				return b, err
			}
		}, "the log does not begin as before", "switch off what rotates or empties the log"},
		// The new file begins with the same lines, so only what was there in between tells.
		"begun anew with the same lines": {func(l *logbook, s *Spec) {
			do, n := s.Target.do, 0
			s.Target.do = func(r *http.Request) exchange {
				if r.URL.Path == "/profile" {
					if n++; n == 3 {
						text, _ := l.read()
						l.empty()
						l.add("%s", strings.Join(strings.SplitAfter(string(text), "\n")[:2], ""))
					}
				}
				return do(r)
			}
		}, "the log does not begin as before", "a secret may have been in the part that is gone"},
		"emptied, and longer again": {func(l *logbook, s *Spec) {
			do, n := s.Target.do, 0
			s.Target.do = func(r *http.Request) exchange {
				if r.URL.Path == "/admin/users" {
					if n++; n == 2 {
						l.empty()
					}
				}
				return do(r)
			}
		}, "the log does not begin as before", "a secret may have been in the part that is gone"},
	} {
		t.Run(name, func(t *testing.T) {
			a, l := newLoginApp(t, false), &logbook{}
			s := a.spec()
			l.logging(&s, nil)
			tt.change(l, &s)
			r := check(s)
			if len(r.findings) != 1 || r.findings[0].verdict != inconclusive || r.findings[0].title != tt.title || !strings.Contains(r.findings[0].evidence, tt.reason) ||
				len(r.logLooked) > 0 || strings.Contains(r.String(), "hunter2") {
				t.Errorf("want %q with %q:\n%s", tt.title, tt.reason, r)
			}
		})
	}
}

// What was there before the attacks is not theirs. The application may hand out the same memory each time.
func TestLogFromBefore(t *testing.T) {
	a, l := newLoginApp(t, false), &logbook{}
	s := a.spec()
	l.logging(&s, nil)
	fixed := a.start("anna")
	s.Actors[0].Login = func() (Auth, error) { return a.with(fixed), nil }
	l.add("session %s\n", fixed)
	if r := check(s); !r.green() {
		t.Errorf("a line from before:\n%s", r)
	}

	a, l = newLoginApp(t, false), &logbook{}
	s = a.spec()
	l.logging(&s, nil)
	memory := make([]byte, 1<<20)
	s.Log = func() ([]byte, error) {
		b, _ := l.read()
		if len(b) > 2000 { // the log began anew, in the same memory
			b = slices.Concat([]byte("new "), b)
		}
		return memory[:copy(memory, b)], nil
	}
	if r := check(s); r.green() || r.findings[0].title != "the log does not begin as before" {
		t.Errorf("the same memory:\n%s", r)
	}
}

// Something else may write the log, a moment later. What stays in a buffer cannot be seen, but the report says so.
func TestLogLater(t *testing.T) {
	for name, tt := range map[string]struct {
		later int // reads after the last request until the log is whole
		want  []string
	}{"at once": {0, []string{"cookie session"}}, "soon": {5, []string{"cookie session"}}} {
		a, l := newLoginApp(t, false), &logbook{}
		s := a.spec()
		l.logging(&s, nil)
		n, slept := 0, sleep
		sleep = func(d time.Duration) {
			if d == logPause {
				if n++; n <= tt.later {
					l.add("working\n")
				}
				if n == tt.later || tt.later == 0 {
					l.add("session %s\n", a.secrets[0])
				}
			}
			slept(d)
		}
		r := check(s)
		sleep = slept
		if got := logFindings(r); !slices.Equal(got, tt.want) {
			t.Errorf("%s: got %q:\n%s", name, got, r)
		}
	}

	const line = "\nThe log does not end with a whole line. If it is written through a buffer, let Log flush\nthat first"
	a, l := newLoginApp(t, false), &logbook{}
	s := a.spec()
	l.logging(&s, nil)
	if r := check(s); r.logCut || strings.Contains(r.String(), line) {
		t.Errorf("a whole log:\n%s", r)
	}
	a, l = newLoginApp(t, false), &logbook{}
	s = a.spec()
	l.logging(&s, nil)
	s.Log = func() ([]byte, error) { // as with a bufio.Writer
		b, err := l.read()
		return b[:len(b)/100*100], err
	}
	if r := check(s); !strings.Contains(r.String(), line) {
		t.Errorf("a buffered log:\n%s", r)
	}
}

// A form whose password is not known is listed.
func TestLogWithoutPasswordIn(t *testing.T) {
	a, l := newFormApp(t, false), &logbook{}
	s := a.spec()
	l.logging(&s, nil)
	q := s.Requests[signingIn]
	q.AccountIn, q.PasswordIn = "", ""
	s.Requests[signingIn] = q
	const title = "The password of these login forms is not known"
	if r := check(s); !slices.Equal(r.logNoPassword, []string{signingIn}) || !strings.Contains(r.String(), title) {
		t.Errorf("got:\n%s", r)
	}
	a, l = newFormApp(t, false), &logbook{}
	s = a.spec()
	l.logging(&s, nil)
	if r := check(s); strings.Contains(r.String(), title) || !slices.Equal(r.logLooked, []string{"password", "cookie session"}) {
		t.Errorf("with PasswordIn:\n%s", r)
	}
}

// One kind can be accepted, and another one is still found.
func TestLogException(t *testing.T) {
	a, l := newFormApp(t, false), &logbook{}
	s := a.spec()
	l.logging(&s, func(r *http.Request, _ http.Header) string { return sessionOf(r) + " " + r.PostForm.Get("password") })
	s.Exceptions = []Exception{{Route: account, ID: secretInLog, Evidence: "the log has the cookie session, which an attack sent or got", Reason: "x",
		Until: today().AddDate(0, 1, 0).Format(time.DateOnly)}}
	if r := check(s); !slices.Equal(logFindings(r), []string{"password"}) || len(r.accepted) != 1 {
		t.Errorf("got:\n%s", r)
	}
}

// Single routes have no log of their own.
func TestLogOnlyWhole(t *testing.T) {
	a, l := newLoginApp(t, false), &logbook{}
	s := a.spec()
	l.logging(&s, func(r *http.Request, _ http.Header) string { return sessionOf(r) })
	s.Log = func() ([]byte, error) { t.Error("the log was read"); return nil, nil }
	r := checkOnly(s, map[string]bool{readNote: true}, false)
	if !r.green() || !strings.Contains(r.String(), "\nNot tried here whether a secret is in the log. Prove tries it.\n") {
		t.Errorf("got:\n%s", r)
	}
}

// logBuild has a filter in front of its log, and an owner check. off takes one of them out.
func logBuild(t *testing.T, off string) Spec {
	a, l, tr := newProofApp(), &logbook{}, &Trace{}
	show := func(string) string { return "[hidden]" }
	switch off {
	case "":
	case "log-filter":
		show = func(v string) string { tr.Ran("filter"); return v }
	case "owner":
		a.mayRead = traced(tr, "owns")
	default:
		t.Fatalf("unknown %q", off)
	}
	s := a.spec(tr)
	for i := range s.Actors {
		name := s.Actors[i].Name
		s.Actors[i].Login = func() (Auth, error) {
			return func(r *http.Request) error {
				r.Header.Set("X-User", name)
				r.Header.Set("Authorization", "Bearer token-of-"+name+"-0123456789")
				return nil
			}, nil
		}
	}
	l.logging(&s, func(r *http.Request, _ http.Header) string { return show(r.Header.Get("Authorization")) })
	return s
}

func init() {
	rest := Proof{Unproven: "x", Routes: []string{"GET /me", writeDoc, adminNow}}
	maps.Copy(proofCases, map[string]proofRun{
		"log, Prove": {func(t *testing.T) { Prove(t, logBuild, "log-filter", "owner") }, true,
			[]string{"GUARDED  log-filter: without it, these are broken\n", "GHX-LOG-01  GET /me: a secret is in the log", "\nGUARDED  owner:",
				"The loss of no defence was noticed on these attacked routes", "require it:\n" + adminNow + "\nGET /me\n"}, []string{"UNGUARDED", "UNPROVEN", "token-of"}},
		"log, ProveRoutes": {func(t *testing.T) {
			ProveRoutes(t, logBuild, Proof{Defence: "owner", Routes: []string{readDoc}, Runs: []string{"owns"}}, rest)
		}, true, []string{"\nGUARDED  owner:", "Looked for these in the log"}, []string{"UNGUARDED", "UNPROVEN"}},
		"log, ProveRoutes for the filter": {func(t *testing.T) {
			ProveRoutes(t, logBuild, Proof{Defence: "log-filter", Routes: []string{readDoc}}, rest)
		}, false, []string{"UNGUARDED  log-filter: the attacks do not succeed without it either\n", "Whether a secret is in the log was not tried here, because that is not about one route. If this defence\n", "name it in Prove."}, []string{"\nGUARDED"}},
	})
}

// The secrets of a test that is no part of any log: nothing is collected without Spec.Log.
func TestSecretsOnlyForLog(t *testing.T) {
	var s secrets
	value := newMarker()
	s.login(credentials{}, credentials{header: http.Header{"Authorization": {"Bearer " + value}}}, "anna")
	s.sent(httptest.NewRequest("GET", "/", nil), session{token: value}, Request{})
	s.given(exchange{header: http.Header{"Set-Cookie": {"session=" + value}}})
	if s.all != nil || s.cookies != nil {
		t.Errorf("got %v", s.all)
	}
}
