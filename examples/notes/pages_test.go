package notes

import (
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

// The Content-Security-Policy of guard switches off scripts and styles inside a page, and everything
// from other sites. A browser does not tell the user, so no page may have them.
var switchedOff = regexp.MustCompile(`(?i)<(script|style|link|iframe|base)\b|\s(style|on[a-z]+)\s*=|javascript:|\s(src|href|action)\s*=\s*["']?\s*(https?:)?//`)

func TestPagesFitThePolicy(t *testing.T) {
	list := pages.Templates()
	seen := 0
	for _, p := range list {
		if p.Name() == "" {
			continue
		}
		seen++
		rec := httptest.NewRecorder()
		var data any = "a text"
		if p.Name() == "notes" || p.Name() == "users" {
			data = []string{"a text"}
		}
		render(rec, p.Name(), data)
		body := rec.Body.String()
		if part := switchedOff.FindString(body); part != "" {
			t.Errorf("page %q has %q, which browsers switch off", p.Name(), part)
		}
		if p.Name() != "login" && !strings.Contains(body, "a text") {
			t.Errorf("page %q was not written to its end: %s", p.Name(), body)
		}
	}
	if seen != 5 {
		t.Errorf("%d pages", seen)
	}
}
