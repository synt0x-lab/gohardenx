package guard_test

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/guard"
	"github.com/synt0x-lab/gohardenx/route"
)

func ExampleWithoutRules() {
	mux := http.NewServeMux() // or a router of chi, Gin, Echo, gorilla/mux
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("hello")) })

	h, err := guard.WithoutRules(mux, guard.Basics{})
	if err != nil {
		log.Fatal(err)
	}
	server := &http.Server{Addr: "127.0.0.1:8080", Handler: h, ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(server.ListenAndServe())
}

// A payment service sends its requests from a server, and signs them.
func ExampleOff() {
	basics := guard.Basics{
		MaxBodyOn: map[string]int64{"POST /projects/{id}/upload": 20 << 20},
		Off: []guard.Off{
			{Defence: "csrf", Route: "POST /webhooks/stripe", Reason: "Stripe signs its requests"},
		},
	}
	h, err := guard.WithoutRules(http.NewServeMux(), basics)
	_, _ = h, err
}

// Notes that belong to somebody. A database would answer with a query that has both the note and the
// user in it.
func ExampleOwns() {
	owners := map[string]string{"7": "anna", "8": "ben"}
	ownsNote := func(_ context.Context, u guard.User, params map[string]string) (bool, error) {
		return owners[params["id"]] == u.ID, nil
	}

	mux := &route.Mux{}
	mux.HandleFunc("GET /notes/{id}", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "note %s of %s", r.PathValue("id"), guard.UserOf(r).ID)
	})
	h, err := guard.WithRules(mux, guard.Config{
		Rules: access.Rules{"GET /notes/{id}": access.Owner("note")},
		Owns:  guard.Owns{"note": ownsNote},
		User: func(*http.Request) (guard.User, error) { // a real one looks up the session
			return guard.User{ID: "anna"}, nil
		},
	})
	if err != nil {
		log.Fatal(err)
	}

	for _, address := range []string{"/notes/7", "/notes/8", "/notes/9"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", address, nil))
		fmt.Println(address, w.Code)
	}
	// Output:
	// /notes/7 200
	// /notes/8 404
	// /notes/9 404
}
