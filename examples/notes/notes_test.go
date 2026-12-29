package notes

import (
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

// What the attacks do not look at.
func TestApplication(t *testing.T) {
	a := newTestApp()
	h := a.handler(t)
	id := strconv.Itoa(a.AddNote(a.ids["anna"], "the text"))
	signIn, err := a.loginAs("anna")()
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, body string, length int64) *http.Request {
		r := httptest.NewRequest(method, "http://"+hosts[0]+"/notes/"+id, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.ContentLength = length
		if err := signIn(r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	send := func(r *http.Request) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	// -1 is a body without a length. Only the handler notices that it is too large.
	large := url.Values{"text": {strings.Repeat("a", 2*maxBody)}}.Encode()
	if w := send(request("POST", large, -1)); w.Code != http.StatusBadRequest {
		t.Errorf("a body that is too large: %d", w.Code)
	}
	if w := send(request("GET", "", 0)); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "the text") {
		t.Errorf("the note is not as before: %d %s", w.Code, w.Body)
	}

	// Somebody deletes the note after guard has looked at it.
	for name, handler := range map[string]http.HandlerFunc{"show": a.showNote, "edit": a.editNote, "delete": a.deleteNote} {
		r := request("POST", "text=x", 6)
		r.SetPathValue("id", "999999")
		w := httptest.NewRecorder()
		if handler(w, r); w.Code != http.StatusNotFound {
			t.Errorf("%s: %d", name, w.Code)
		}
	}

	// A session that is over is no login, and the page to sign in is next.
	for k, s := range a.sessions {
		s.expires = time.Now().Add(-time.Second)
		a.sessions[k] = s
	}
	if w := send(request("GET", "", 0)); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login" {
		t.Errorf("after the end of the session: %d %q", w.Code, w.Header().Get("Location"))
	}
}

// Each line is a request that must change nothing, or the only way to see that one did its work.
func TestForms(t *testing.T) {
	a := newTestApp()
	h := a.handler(t)
	note := "/notes/" + strconv.Itoa(a.AddNote(a.ids["anna"], "the <b>text</b>"))
	const other = "another-long-password"
	form := func(pairs ...string) url.Values {
		v := url.Values{}
		for i := 0; i < len(pairs); i += 2 {
			v.Set(pairs[i], pairs[i+1])
		}
		return v
	}
	as := func(name string) *http.Cookie { // without the form, which this test is about
		a.sessions[sha256.Sum256([]byte("of "+name))] = session{user: a.ids[name], expires: time.Now().Add(time.Hour)}
		return &http.Cookie{Name: cookieName, Value: "of " + name}
	}
	for _, step := range []struct {
		what, who, method, path string
		form                    url.Values
		status                  int
		shows                   string
	}{
		{"a wrong password", "", "POST", "/login", form("name", "anna", "password", other), 401, "wrong name or password"},
		{"no password", "", "POST", "/login", form("name", "anna"), 401, "wrong name or password"},
		{"an unknown name", "", "POST", "/login", form("name", "nobody", "password", password), 401, "wrong name or password"},
		{"no name", "", "POST", "/login", form("password", password), 401, "wrong name or password"},

		{"the wrong current password", "anna", "POST", "/password", form("current", other, "new", other), 422, "wrong password"},
		{"a short password", "anna", "POST", "/password", form("current", password, "new", "11-letters-"), 422, "too short"},
		{"the old password is still the right one", "", "POST", "/login", form("name", "anna", "password", password), 303, ""},
		{"a new password", "anna", "POST", "/password", form("current", password, "new", other), 303, ""},
		{"the old password after that", "", "POST", "/login", form("name", "anna", "password", password), 401, ""},
		{"the new password", "", "POST", "/login", form("name", "anna", "password", other), 303, ""},

		{"an empty text", "anna", "POST", note, form("text", ""), 422, "text is required"},
		{"the note, without HTML of its own", "anna", "GET", note, nil, 200, "<p>the &lt;b&gt;text&lt;/b&gt;</p>"},
		{"the list too", "anna", "GET", "/mine", nil, 200, "<li>the &lt;b&gt;text&lt;/b&gt;</li>"},

		{"delete the user", "admin", "DELETE", "/admin/users/" + strconv.Itoa(a.ids["anna"]), nil, 204, ""},
		{"the note of a deleted user", "admin", "GET", note, nil, 404, ""},
	} {
		r := httptest.NewRequest(step.method, "http://"+hosts[0]+step.path, strings.NewReader(step.form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if step.who != "" {
			r.AddCookie(as(step.who))
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != step.status || !strings.Contains(w.Body.String(), step.shows) {
			t.Errorf("%s: not %d with %q, but %d %s", step.what, step.status, step.shows, w.Code, w.Body)
		}
		if signedIn := len(w.Result().Cookies()) > 0; signedIn != (step.path == "/login" && step.status == 303) {
			t.Errorf("%s: a session cookie: %v", step.what, signedIn)
		}
	}
}
