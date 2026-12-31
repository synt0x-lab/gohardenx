package guard_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/synt0x-lab/gohardenx/guard"
)

func TestLocalPath(t *testing.T) {
	const fallback = "/start"
	for _, s := range []string{
		"/", "/notes", "/notes?page=2", "/notes?next=//a.example#top", "/notes#top", "/a//b", "/a b", "/.", "/..//a.example",
		"/%5ca.example", "/%5c%5ca.example", "/%2fa.example", "/%2f%2fa.example", "/%09/a.example", "/%0d%0aSet-Cookie:a=b", // a browser decodes no part of a path
		"/https://a.example", "/@a.example", "/jegyzet/\u00e1rv\u00edz", "/%zz",
	} {
		if got := guard.LocalPath(s, fallback); got != s {
			t.Errorf("%q: got %q", s, got)
		}
	}
	for _, s := range []string{
		"", " ", "notes", "?page=2", "#top", ".", "./notes", "../notes", " /notes",
		"//a.example", "///a.example", "//", "//app.example/notes", `/\a.example`, `\/a.example`, `\\a.example`, `\a.example`,
		`/./\a.example`, `/a/../\a.example`, `/notes?q=\`, "/\t/a.example", "/\n/a.example", "/\r\n/a.example", "/notes\r\nSet-Cookie: a=b", "\t//a.example",
		"/notes\x00", "/notes\x7f", "/notes\u0085", "https://a.example", "http://app.example/notes", "https:a.example", "https:/a.example", "javascript:alert(1)", "mailto:a@a.example",
		"//b\u00fccher.example", "/\\b\u00fccher.example", "https://b\u00fccher.example", "//a\uff0eexample",
	} {
		if got := guard.LocalPath(s, fallback); got != fallback {
			t.Errorf("%q: got %q", s, got)
		}
	}
	if got := guard.LocalPath("//a.example", "https://sso.example/"); got != "https://sso.example/" {
		t.Errorf("the fallback is %q", got)
	}
}

// http.Redirect shortens a path. What it makes of these must still be here.
func TestLocalPathWithRedirect(t *testing.T) {
	for next, want := range map[string]string{
		`/./\a.example`: "/start", `/a/../\a.example`: "/start", "/..//a.example": "/a.example", "/a/..//a.example/": "/a.example/", "/%5ca.example": "/%5ca.example",
	} {
		w := httptest.NewRecorder()
		http.Redirect(w, httptest.NewRequest(http.MethodGet, "/deep/login", nil), guard.LocalPath(next, "/start"), http.StatusSeeOther)
		if got := w.Header().Get("Location"); got != want {
			t.Errorf("%q: got %q, want %q", next, got, want)
		}
	}
}

// Why the comment says to use the result as it is. If this fails, url.Parse has changed, and the sentence may go.
func TestLocalPathParsedAgain(t *testing.T) {
	next := guard.LocalPath("/%2f @a.example/", "/start")
	u, err := url.Parse(next)
	if err != nil || !strings.HasPrefix(u.Path, "//") || !strings.HasPrefix(u.String(), "//") {
		t.Errorf("%q: the path is %q, and the text %q, %v", next, u.Path, u, err)
	}
}
