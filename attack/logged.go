package attack

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// shortestSecret is how long a text must be to be looked for in the log. A shorter one, such as
// "password", may stand there for another reason.
const shortestSecret = 12

// secrets are what the attacks sent and no log may have: by kind and value, with the users who sent it.
type secrets struct {
	wanted  bool // Spec.Log is set
	all     map[string]map[string][]string
	cookies []string // names of those that belong to a login
}

func (s *secrets) add(kind, value, user string) {
	if !s.wanted || value == "" {
		return
	}
	if s.all == nil {
		s.all = map[string]map[string][]string{}
	}
	if s.all[kind] == nil {
		s.all[kind] = map[string][]string{}
	}
	users := s.all[kind][value]
	if user != "" {
		note(&users, user)
	}
	s.all[kind][value] = users
}

var (
	// noCredentials are headers that Auth may set, and that say nothing about a login.
	noCredentials = regexp.MustCompile(`^(Accept.*|Cache-Control|Content-.*|Origin|Referer|Sec-.*|User-Agent|X-Requested-With)$`)
	authScheme    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]* +([^ ]+)$`)
)

const inAuthorization = "header Authorization"

// login remembers what Auth added to a request.
func (s *secrets) login(before, after credentials, user string) {
	if !s.wanted {
		return
	}
	old := before.parts()
	for part, text := range after.parts() {
		if old[part] == text || part.in == "header" && noCredentials.MatchString(part.name) {
			continue
		}
		kind := part.in + " " + part.name
		if part.in == "cookie" {
			note(&s.cookies, part.name)
		}
		for value := range strings.SplitSeq(text, "\n") {
			if part.in == "header" {
				if m := authScheme.FindStringSubmatch(value); m != nil {
					value = m[1]
				}
			}
			s.add(kind, value, user)
			if plain, err := base64.StdEncoding.DecodeString(value); err == nil && kind == inAuthorization {
				if _, password, ok := strings.Cut(string(plain), ":"); ok {
					s.add("password in the "+inAuthorization, password, user)
				}
			}
		}
	}
}

// sent remembers the other secrets of a request. A page may have replaced the cookie from Auth.
func (s *secrets) sent(req *http.Request, by session, q Request) {
	if !s.wanted {
		return
	}
	s.known(req.Cookies())
	s.add("CSRF token", by.token, "")
	if q.PasswordIn != "" {
		password, _ := q.Body.text(q.PasswordIn)
		s.add("password", password, "")
	}
}

// given remembers the login cookies of an answer, such as the one after a login or after a logout.
func (s *secrets) given(res exchange) {
	if s.wanted {
		s.known(cookiesOf(res))
	}
}

func (s *secrets) known(cookies []*http.Cookie) {
	for _, c := range cookies {
		if slices.Contains(s.cookies, c.Name) && c.MaxAge >= 0 {
			s.add("cookie "+c.Name, c.Value, "")
		}
	}
}

// watchedLog is what the log had so far.
type watchedLog struct {
	began int
	seen  []byte
	prob  *problem
}

// readLog makes sure that the log only grows. If it began anew, what was written before is lost.
func (r *runner) readLog() {
	l := r.log
	if l == nil || l.prob != nil {
		return
	}
	text, err := r.spec.Log()
	switch {
	case err != nil:
		l.prob = &problem{title: "the log could not be read", reason: explain("Log returned an error", err)}
	case !bytes.HasPrefix(text, l.seen):
		l.prob = &problem{title: "the log does not begin as before", reason: "during the attacks, it became shorter or began anew, so a secret may have been in the part that is gone. " +
			"Log must return everything since the application started: switch off what rotates or empties the log in the test"}
	default:
		l.seen = bytes.Clone(text) // the application may use the same memory again
	}
}

// openLog begins to watch the log. A run about single routes does not: a secret in the log belongs to none.
func (r *runner) openLog() {
	if r.spec.Log == nil || r.only != nil {
		r.report.logUntried = r.spec.Log != nil
		return
	}
	r.log = &watchedLog{}
	r.secrets.wanted = true
	r.readLog()
	r.log.began = len(r.log.seen)
}

// How long the log may take to have what was written last, for example because something else writes it.
const (
	logPause = 100 * time.Millisecond
	logReads = 10
)

// attackLog looks for what all attacks sent. It is the last one, so that nothing is missing.
func (r *runner) attackLog() {
	l := r.log
	if l == nil {
		return
	}
	for range logReads {
		n := len(l.seen)
		sleep(logPause)
		if r.readLog(); l.prob != nil || len(l.seen) == n && n > l.began {
			break
		}
	}
	for kind, codes := range r.codes {
		for _, code := range codes {
			r.secrets.add("code of the object "+kind, code, "")
		}
	}
	for _, s := range r.spec.Sessions {
		if p, err := parsePattern(s.SignIn); err == nil && r.requestFor(p).PasswordIn == "" {
			note(&r.report.logNoPassword, p.String())
		}
	}
	p := r.logins[0].pattern // as with slow clients: an Exception needs a route
	fail := func(title, reason string) { r.undecided(p, problem{title: title, reason: reason, global: true}, "") }
	look := r.lookedFor()
	written := l.seen[l.began:]
	switch {
	case l.prob != nil:
		fail(l.prob.title, l.prob.reason)
		return
	case len(written) == 0:
		fail("nothing was written to the log", "Log returned the same before the attacks and after them, so nothing shows that it is the log of this application, or that it is written at all. If it is written through a buffer, let Log flush that first")
		return
	case len(look) == 0:
		fail("there is no secret to look for in the log", "every login, password and code in this test is shorter than "+strconv.Itoa(shortestSecret)+" characters, or no secret. Use some like the real ones")
		return
	}
	if written[len(written)-1] != '\n' {
		r.report.logCut = true
	}
	found := find(written, look)
	for _, kind := range sortedKeys(look) {
		note(&r.report.logLooked, kind)
		form, ok := found[kind]
		if !ok {
			continue
		}
		f := proven(secretInLog, p.String())
		f.what = []string{kind}
		f.evidence = "the log has the " + kind + ", which an attack sent or got"
		f.aside = "it stands there " + form + ". This is about the whole application: the route is only that of LoginCheck, so that an Exception can name it"
		if kind != inAuthorization && (strings.HasPrefix(kind, "header ") || strings.HasPrefix(kind, "parameter ") || strings.HasPrefix(kind, "cookie ")) {
			f.aside += ". If Auth adds it and it is no secret, such as the number of a tenant, accept it with an Exception"
		}
		f.repeat = "send requests with the " + kind + ", and look for it in what Log returns (the value is omitted)"
		r.report.add(f, "", "", 0)
	}
	if len(found) == 0 {
		r.report.hold(p.String(), false)
	}
}

// lookedFor returns the values of each kind that are secret, and long enough. The report lists the rest.
func (r *runner) lookedFor() map[string][]string {
	var public []string
	for _, a := range r.spec.Actors {
		public = append(public, a.Name, a.user(), a.Sees)
	}
	out := map[string][]string{}
	for _, kind := range sortedKeys(r.secrets.all) {
		for _, value := range sortedKeys(r.secrets.all[kind]) {
			users := r.secrets.all[kind][value]
			switch {
			case slices.ContainsFunc(public, func(s string) bool { return strings.EqualFold(s, value) }),
				len(users) > 1 && kind != inAuthorization && !strings.HasPrefix(kind, "password"):
				note(&r.report.logPublic, kind)
			case len(value) < shortestSecret:
				note(&r.report.logShort, kind)
			default:
				out[kind] = append(out[kind], value)
			}
		}
	}
	return out
}

// logged is one way in which a log has a text.
type logged struct{ kind, text, form string }

// formsOf returns the usual ones, the plain text first.
func formsOf(s string) []logged {
	var out []logged
	add := func(form, text string) {
		if len(text) >= shortestSecret && !slices.ContainsFunc(out, func(w logged) bool { return w.text == text }) {
			out = append(out, logged{text: text, form: form})
		}
	}
	inJSON := func(s string, escape bool) string {
		var b bytes.Buffer
		e := json.NewEncoder(&b)
		e.SetEscapeHTML(escape)
		_ = e.Encode(s)
		return strings.TrimSuffix(strings.TrimPrefix(strings.TrimSuffix(b.String(), "\n"), "\""), "\"")
	}
	add("as it is", s)
	if plain, err := url.QueryUnescape(s); err == nil {
		add("decoded", plain)
	}
	const escaped = "with the escapes of JSON, Go, HTML or a URL"
	for _, text := range []string{inJSON(s, true), inJSON(s, false), strconv.Quote(s)[1 : len(strconv.Quote(s))-1], url.QueryEscape(s), url.PathEscape(s), html.EscapeString(s)} {
		add(escaped, text)
		add(escaped, inJSON(text, true)) // a text inside another one, such as a body that is logged as JSON
		add(escaped, inJSON(text, false))
	}
	add("in Base64", base64.RawStdEncoding.EncodeToString([]byte(s)))
	add("in Base64", base64.RawURLEncoding.EncodeToString([]byte(s)))
	add("in hexadecimal", hex.EncodeToString([]byte(s)))
	add("in hexadecimal", strings.ToUpper(hex.EncodeToString([]byte(s))))
	return out
}

// find returns the form in which each kind was found first. It goes through the log once, however many secrets
// there are: a run has thousands.
func find(log []byte, look map[string][]string) map[string]string {
	index := map[[shortestSecret]byte][]logged{}
	for _, kind := range sortedKeys(look) {
		for _, value := range look[kind] {
			for _, w := range formsOf(value) {
				w.kind = kind
				at := [shortestSecret]byte([]byte(w.text))
				index[at] = append(index[at], w)
			}
		}
	}
	found := map[string]string{}
	for i := 0; i+shortestSecret <= len(log); i++ {
		for _, w := range index[[shortestSecret]byte(log[i:])] {
			if found[w.kind] == "" && bytes.HasPrefix(log[i:], []byte(w.text)) {
				found[w.kind] = w.form
			}
		}
	}
	return found
}
