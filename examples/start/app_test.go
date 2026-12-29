package start

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// What the attacks do not look at.
func TestApplication(t *testing.T) {
	a := newApp()
	a.addUser("anna", "user")
	a.addNote("anna", "the <b>text</b>")
	h, cookie := guarded(t, a), a.startSession("anna")
	// The attacks do not see this cookie, because no route of this application sets it.
	if !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteLaxMode {
		t.Errorf("the session cookie is not protected: HttpOnly %v, Secure %v, SameSite %v", cookie.HttpOnly, cookie.Secure, cookie.SameSite)
	}
	send := func(method, body string, length int64) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://"+hosts[0]+"/notes/1", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.ContentLength = length
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	shows := func(status int, text string) {
		t.Helper()
		if w := send("GET", "", 0); w.Code != status || !strings.Contains(w.Body.String(), text) {
			t.Errorf("not %d with %q: %d %s", status, text, w.Code, w.Body)
		}
	}
	shows(http.StatusOK, "<p>the &lt;b&gt;text&lt;/b&gt;</p>")

	// -1 is a body without a length. Only the handler notices that it is too large.
	large := url.Values{"text": {strings.Repeat("a", 2<<20)}}.Encode()
	if w := send("POST", large, -1); w.Code != http.StatusBadRequest {
		t.Errorf("a body that is too large: %d", w.Code)
	}
	shows(http.StatusOK, "text")

	a.sessions[cookie.Value] = session{"anna", time.Now().Add(-time.Second)}
	shows(http.StatusUnauthorized, "")
}
