package seam

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
)

func TestMet(t *testing.T) {
	r := httptest.NewRequest("GET", "/a%2Fb?x=1", nil)
	one, two := &Guard{Offs: []Off{{Defence: "csrf"}}}, &Guard{}
	Meet(r, one) // nobody listens
	var none *Met
	if all := none.Guards(); all != nil {
		t.Errorf("without a listener: got %v", all)
	}
	ctx, met := Listen(r.Context())
	if all := met.Guards(); len(all) > 0 {
		t.Errorf("without a guard: got %v", all)
	}
	r = r.WithContext(ctx)
	Meet(r, one)
	http.StripPrefix("/a", http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { Meet(r, two) })).ServeHTTP(nil, r)
	if all := met.Guards(); !slices.Equal(all, []Meeting{{one, "/a%2Fb"}, {two, "%2Fb"}}) {
		t.Errorf("got %v", all)
	}
}

// An application may use several goroutines for one request. This needs the race detector.
func TestMeetAtOnce(t *testing.T) {
	r := httptest.NewRequest("GET", "/a", nil)
	ctx, met := Listen(r.Context())
	r = r.WithContext(ctx)
	g := &Guard{}
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			Meet(r, g)
			met.Guards()
		})
	}
	wg.Wait()
	if all := met.Guards(); !slices.Equal(all, slices.Repeat([]Meeting{{g, "/a"}}, 20)) {
		t.Errorf("got %v", all)
	}
}
