package attack

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// A strict decoder accepts an invented session ID if it accepts the real one. Otherwise the application refuses it for
// its form, and nobody learns what it does with an unknown session.
func TestInventedIsStrict(t *testing.T) {
	forms := map[string]*base64.Encoding{"std": base64.StdEncoding, "raw std": base64.RawStdEncoding, "url": base64.URLEncoding, "raw url": base64.RawURLEncoding}
	for name, enc := range forms {
		for _, fixed := range []string{"", "v2.", "sess_", "s-"} {
			for size := 9; size <= 48; size++ {
				for range 20 {
					id := func() string { return fixed + enc.EncodeToString(random(size)) }
					value, another := id(), ""
					if fixed != "" {
						another = id()
					}
					got := inventID(value, another)
					b, err := enc.Strict().DecodeString(strings.TrimPrefix(got, fixed))
					if got == value || len(got) != len(value) || !strings.HasPrefix(got, fixed) || err != nil || len(b) != size {
						t.Fatalf("%s, %d bytes after %q: %q became %q: %v", name, size, fixed, value, got, err)
					}
				}
			}
		}
		// In a cookie, some of its characters may be escaped, and it may be one of several parts.
		for range 200 {
			value := url.QueryEscape(enc.EncodeToString(random(32))) + "." + url.QueryEscape(enc.EncodeToString(random(16)))
			first, second, _ := strings.Cut(inventID(value, ""), ".")
			for _, part := range []string{first, second} {
				if text, err := url.QueryUnescape(part); err != nil {
					t.Fatal(err)
				} else if _, err := enc.Strict().DecodeString(text); err != nil {
					t.Fatalf("%s: %q became %q: %v", name, value, part, err)
				}
			}
		}
	}
	plain := base32.StdEncoding.WithPadding(base32.NoPadding)
	for range 200 {
		value := rand.Text()
		if got := inventID(value, ""); got == value || len(got) != len(value) {
			t.Fatalf("%q became %q", value, got)
		} else if _, err := plain.DecodeString(got); err != nil {
			t.Fatalf("%q became %q: %v", value, got, err)
		}
	}
	value, all := base64.RawURLEncoding.EncodeToString(random(32)), map[string]bool{}
	for range 200 {
		all[inventID(value, "")] = true
	}
	if len(all) != 200 {
		t.Errorf("%d of 200 values", len(all))
	}
	// Only the end of each piece is special. A value with other digits than base32 has gets all ten.
	const wide = "QQQQQQ-QQQQ+QQQQ_QQQQ/QQQQ00000=QQQQ00000Q.QQQQQQQ"
	at := make([]map[byte]bool, len(wide))
	for range 500 {
		for i, c := range []byte(inventID(wide, "")) {
			if at[i] == nil {
				at[i] = map[byte]bool{}
			}
			at[i][c] = true
		}
	}
	for i, c := range []byte(wide) {
		want := map[bool]int{true: 26, false: 1}[c == 'Q']
		if c == '0' {
			want = 10
		}
		if i+1 == len(wide) || c == 'Q' && wide[i+1] == '.' {
			want = 2 // A and Q
		} else if c == '0' && wide[i+1] == '=' {
			want = 3 // 0, 4 and 8
		}
		if len(at[i]) != want {
			t.Errorf("place %d of %s: %d characters, want %d", i, wide, len(at[i]), want)
		}
	}
	// A short value may have any character at its end, because the users may have all others.
	ends := map[byte]bool{}
	for range 200 {
		ends[inventID("4", "")[0]] = true
	}
	if len(ends) != 9 {
		t.Errorf("a short value has %d ends", len(ends))
	}
}

func random(size int) []byte {
	b := make([]byte, size)
	_, _ = rand.Read(b)
	return b
}

// An application that lets an unknown session in, but only looks for one that has the right form.
func TestStrictApplication(t *testing.T) {
	plain := base32.StdEncoding.WithPadding(base32.NoPadding)
	for name, tt := range map[string]struct {
		token  func() string
		decode func(string) ([]byte, error)
	}{
		"base64url": {func() string { return base64.RawURLEncoding.EncodeToString(random(32)) }, base64.RawURLEncoding.Strict().DecodeString},
		"base64":    {func() string { return base64.StdEncoding.EncodeToString(random(16)) }, base64.StdEncoding.Strict().DecodeString},
		"rand.Text": {rand.Text, plain.DecodeString},
	} {
		for range 10 { // a value without this form would get in now and then
			refused := false
			a := newInventedApp(func(w http.ResponseWriter, r *http.Request) bool {
				c, _ := r.Cookie("session")
				if _, err := tt.decode(c.Value); err != nil {
					refused = true
					return status(http.StatusUnauthorized, "")(w, r)
				}
				return true
			})
			a.token = tt.token
			if r := check(a.spec()); refused || len(inventedOnly(r)) != 3 {
				t.Fatalf("%s: refused for its form: %v, got:\n%s", name, refused, r)
			}
		}
	}
}
