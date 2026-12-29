package app

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

// A body without a length is too large only while the handler reads it. It must not count as an
// empty form.
func TestLargeForm(t *testing.T) {
	a := New()
	h := guarded(t, a)
	anna := a.Store.AddUser("anna", "anna@example.test", "user", "")
	id := a.Store.AddNote(anna, "the text")
	session := a.Store.StartSession(anna)
	large := url.Values{"text": {strings.Repeat("a", 2*maxBody)}}.Encode()
	for _, path := range []string{"/login", "/notes/" + strconv.Itoa(id)} {
		r := httptest.NewRequest("POST", path, strings.NewReader(large))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.ContentLength = -1
		r.AddCookie(&http.Cookie{Name: "session", Value: session})
		w := httptest.NewRecorder()
		if h.ServeHTTP(w, r); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	if n, ok := a.Store.Note(id); !ok || n.Text != "the text" {
		t.Errorf("the note is not as before: %v %v", n, ok)
	}
}

// A session that has ended, or that somebody made up, is no login.
func TestUnknownSession(t *testing.T) {
	a := New()
	h := guarded(t, a)
	session := a.Store.StartSession(a.Store.AddUser("anna", "anna@example.test", "user", ""))
	a.Store.EndSession(session)
	for _, value := range []string{session, "made-up", ""} {
		r := httptest.NewRequest("GET", "/account", nil)
		r.AddCookie(&http.Cookie{Name: "session", Value: value})
		w := httptest.NewRecorder()
		if h.ServeHTTP(w, r); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login" {
			t.Errorf("%d, and not the page to sign in", w.Code)
		}
	}
}

// A note is text, also if somebody writes HTML into it.
func TestNoteIsText(t *testing.T) {
	a := New()
	h := guarded(t, a)
	anna := a.Store.AddUser("anna", "anna@example.test", "user", "")
	id := a.Store.AddNote(anna, "<b>bold</b>")
	session := a.Store.StartSession(anna)
	for _, path := range []string{"/notes", "/notes/" + strconv.Itoa(id)} {
		r := httptest.NewRequest("GET", path, nil)
		r.AddCookie(&http.Cookie{Name: "session", Value: session})
		w := httptest.NewRecorder()
		if h.ServeHTTP(w, r); !strings.Contains(w.Body.String(), "&lt;b&gt;bold&lt;/b&gt;") {
			t.Errorf("%s: %d %s", path, w.Code, w.Body)
		}
	}
}
