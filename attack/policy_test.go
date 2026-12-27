package attack

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
)

// A policy that allows inline scripts is no finding, but the report says so.
func TestInlineScripts(t *testing.T) {
	const line = "\nThe Content-Security-Policy allows inline scripts ('unsafe-inline')"
	for name, tt := range map[string]struct {
		policies []string // headers
		page     string
		listed   bool
	}{
		"allowed":              {[]string{"script-src 'self' 'unsafe-inline'"}, "", true},
		"by the default":       {[]string{"default-src 'self' 'unsafe-inline'"}, "", true},
		"other letters":        {[]string{"Script-Src 'Unsafe-Inline'"}, "", true},
		"not allowed":          {[]string{"script-src 'self'"}, "", false},
		"only styles":          {[]string{"default-src 'self'; style-src 'unsafe-inline'"}, "", false},
		"a nonce":              {[]string{"script-src 'nonce-YWJj' 'unsafe-inline'"}, "", false},
		"a hash, 256":          {[]string{"script-src 'unsafe-inline' 'sha256-YWJj'"}, "", false},
		"a hash, 384":          {[]string{"script-src 'unsafe-inline' 'sha384-YWJj'"}, "", false},
		"a hash, 512":          {[]string{"script-src 'unsafe-inline' 'sha512-YWJj'"}, "", false},
		"strict-dynamic":       {[]string{"script-src 'strict-dynamic' 'unsafe-inline'"}, "", false},
		"a word like a nonce":  {[]string{"script-src nonce-abc 'unsafe-inline'"}, "", true},
		"a nonce for the rest": {[]string{"default-src 'nonce-YWJj'; script-src 'unsafe-inline'"}, "", true},

		// The first of these that is there counts: script-src-elem or script-src-attr, script-src, default-src.
		"script-src before default-src":        {[]string{"default-src 'unsafe-inline'; script-src 'self'"}, "", false},
		"both before script-src":               {[]string{"script-src 'unsafe-inline'; script-src-elem 'self'; script-src-attr 'none'"}, "", false},
		"only script-src-elem before it":       {[]string{"script-src 'unsafe-inline'; script-src-elem 'self'"}, "", true},
		"only script-src-attr before it":       {[]string{"script-src 'unsafe-inline'; script-src-attr 'none'"}, "", true},
		"script-src-elem allows it":            {[]string{"script-src 'self'; script-src-elem 'unsafe-inline'"}, "", true},
		"script-src-attr allows it":            {[]string{"script-src 'self'; script-src-attr 'unsafe-inline'"}, "", true},
		"both before default-src":              {[]string{"default-src 'unsafe-inline'; script-src-elem 'self'; script-src-attr 'self'"}, "", false},
		"the first of two with the same name":  {[]string{"script-src 'self'; script-src 'unsafe-inline'"}, "", false},
		"a second policy stops it":             {[]string{"script-src 'unsafe-inline'", "script-src 'self'"}, "", false},
		"a second policy after a comma":        {[]string{"script-src 'unsafe-inline', default-src 'none'"}, "", false},
		"a second policy says nothing":         {[]string{"script-src 'unsafe-inline'", "img-src 'self'"}, "", true},
		"each stops one kind":                  {[]string{"script-src 'unsafe-inline'; script-src-elem 'self'", "script-src 'unsafe-inline'; script-src-attr 'none'"}, "", false},
		"in the page":                          {nil, `<meta http-equiv="Content-Security-Policy" content="script-src 'unsafe-inline'">`, true},
		"in the page, and the header stops it": {[]string{"script-src 'self'"}, `<meta http-equiv="Content-Security-Policy" content="script-src 'unsafe-inline'">`, false},
	} {
		a := newTiny()
		a.HandleFunc("GET /page", func(w http.ResponseWriter, _ *http.Request) {
			h := w.Header()
			h.Set("Content-Type", "text/html")
			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("X-Frame-Options", "DENY")
			h.Set("Referrer-Policy", "no-referrer")
			h["Content-Security-Policy"] = tt.policies
			_, _ = io.WriteString(w, "<!doctype html>"+tt.page+"<p>hello")
		})
		s := a.spec()
		s.Rules["GET /page"] = access.Public
		s.SkipChecks = map[string]string{NoStore: "not what this test is about", "X-Content-Type-Options": "same"}
		r := check(s)
		if !r.green() || strings.Contains(r.String(), line) != tt.listed || tt.listed && !strings.Contains(r.String(), "into the page:\n  GET /page\n") {
			t.Errorf("%s: want listed: %t, got:\n%s", name, tt.listed, r)
		}
		s.SkipChecks["Content-Security-Policy"] = "a proxy sets it"
		if text := check(s).String(); strings.Contains(text, line) {
			t.Errorf("%s: listed although the check is skipped:\n%s", name, text)
		}
	}
}

// "/" serves whatever no other route serves. The advice must fit that, and it must work.
func TestStartPageAdvice(t *testing.T) {
	build := func(pattern string, params Params) *report {
		a := newTiny()
		a.HandleFunc(pattern, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "welcome") })
		s := a.spec()
		s.Rules[pattern] = access.Public
		s.Requests[pattern] = Request{Params: params}
		return check(s)
	}
	r := build("GET /", nil)
	for _, want := range []string{"INCONCLUSIVE  GET /: ", `"GET /" also serves every address that no other route serves`, `attack.Params{attack.Tail: ""}`, `register "GET /{$}"`} {
		if !strings.Contains(r.String(), want) {
			t.Errorf("missing %q in:\n%s", want, r)
		}
	}
	if r := build("GET /", Params{Tail: ""}); !r.green() {
		t.Errorf("the first advice does not help:\n%s", r)
	}
	if r := build("GET /{$}", nil); !r.green() {
		t.Errorf("the second advice does not help:\n%s", r)
	}
	if text := build("GET /files/", nil).String(); strings.Contains(text, "no other route serves") || !strings.Contains(text, "the pattern matches everything below it") {
		t.Errorf("another prefix has the advice for the start page:\n%s", text)
	}
}
