package sampletest

import (
	"maps"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/synt0x-lab/gohardenx/attack"
	"github.com/synt0x-lab/gohardenx/guard"
)

// Guarded proves that guard.WithoutRules protects a sample whose own headers and whose own check
// against other sites are gone. build returns the sample without that check, and the attacks on it.
// upload is a route that takes a body, if the sample itself has no limit for bodies.
func Guarded(t *testing.T, upload string, build func(*testing.T) (http.Handler, attack.Spec)) {
	t.Helper()
	defences := []string{"headers", "cache", "csrf"}
	if upload != "" {
		defences = append(defences, "body")
	}
	attack.Prove(t, func(t *testing.T, off string) attack.Spec {
		app, s := build(t)
		h, err := guard.WithoutRules(withoutHeaders(app), guard.Basics{})
		if err != nil {
			t.Fatal(err)
		}
		s.Trace = &attack.Trace{}
		if off != "" {
			h = attack.Without(t, h, s.Trace, off)
		}
		s.Target = attack.Handler(h)
		if upload != "" {
			q := s.Requests[upload]
			q.MaxBody = 1 << 20
			s.Requests[upload] = q
		}
		return s
	}, defences...)
}

// withoutHeaders is an application that sets none of the headers that guard has.
func withoutHeaders(app http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := httptest.NewRecorder()
		app.ServeHTTP(rec, r)
		h := rec.Result().Header // as it was when the answer began
		for _, name := range []string{"Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Cache-Control"} {
			h.Del(name)
		}
		maps.Copy(w.Header(), h)
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
	})
}
