package app

import (
	"net/http"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/attack"
	"github.com/synt0x-lab/gohardenx/examples/internal/sampletest"
	"github.com/synt0x-lab/gohardenx/route"
)

// chi keeps the handler of NotFound apart from its routes, so it is not in their list. Here
// it serves the front page of an application in the browser, and is added by hand.
func fallbackSpec(t *testing.T, a *App, rule access.Rule) attack.Spec {
	s := spec(t, a)
	s.Routes = append(s.Routes, route.Fallback)
	s.Rules["GET "+route.Fallback] = rule
	s.Requests["GET "+route.Fallback] = attack.Request{Shows: "front page"}
	return s
}

func withFrontPage(served *[]string) *App {
	a := New()
	a.Router.NotFound(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		*served = append(*served, r.URL.Path)
		render(w, "text", "front page")
	})
	return a
}

func hello(w http.ResponseWriter, _ *http.Request) { render(w, "text", "hello") }

func TestFallback(t *testing.T) {
	var served []string
	attack.Run(t, fallbackSpec(t, withFrontPage(&served), access.Public))
	if len(served) == 0 {
		t.Error("the handler of NotFound was never reached")
	}
}

// Routes that fit many addresses do not answer in place of the fallback.
func TestFallbackNextToPlaceholders(t *testing.T) {
	var served []string
	a := withFrontPage(&served)
	more := []string{"/{one}", "/{one}/{two}/{three}/{four}/{five}", "/files/*"}
	for _, p := range more {
		a.Router.Get(p, hello)
	}
	s := fallbackSpec(t, a, access.Public)
	s.LeftOut = []attack.LeftOut{{
		Routes: []string{"GET /{one}", "GET /{one}/{two}/{three}/{four}/{five}", "GET /files/"},
		Reason: "they only show that the fallback is found next to them",
	}}
	attack.Run(t, s)
	if len(served) == 0 {
		t.Error("the handler of NotFound was never reached")
	}
}

// A route for everything leaves nothing to the handler of NotFound. Without a check, its
// answer would be taken for that of the fallback, and the test would be green.
func TestFallbackIsHidden(t *testing.T) {
	sampletest.Faulty(t)
	var served []string
	a := withFrontPage(&served)
	a.Router.Get("/*", func(w http.ResponseWriter, _ *http.Request) { render(w, "text", "front page") })
	s := fallbackSpec(t, a, access.Public)
	s.LeftOut = []attack.LeftOut{{Routes: []string{"GET /"}, Reason: "not what this is about"}}
	attack.Run(t, s)
}

func TestFallbackForNobody(t *testing.T) {
	sampletest.Faulty(t)
	var served []string
	attack.Run(t, fallbackSpec(t, withFrontPage(&served), access.Nobody))
}

func TestFallbackRed(t *testing.T) {
	sampletest.Red(t, "TestFallbackIsHidden", "INCONCLUSIVE  GET / (fallback): another route serves this address", "GET / fits it")
	sampletest.Red(t, "TestFallbackForNobody", "GHX-ACCESS-08  GET / (fallback): ")
}
