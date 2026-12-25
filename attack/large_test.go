package attack

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/synt0x-lab/gohardenx/access"
)

// Very large bodies.

const (
	putBig = "PUT /send"
	mib    = 1 << 20
)

// taking is an application with a route that takes this body, of at most 1 MiB.
func taking(b Body, h http.HandlerFunc) Spec {
	s := oneRoute(putBig, access.SignedIn, newTiny().in(h))
	s.Requests[putBig] = Request{Body: b, MaxBody: mib}
	return s
}

// readJSON decodes a body. If limit is 0, there is none.
func readJSON(limit int64) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if limit > 0 {
			r.Body = http.MaxBytesReader(w, r.Body, limit)
		}
		var v any
		if json.NewDecoder(r.Body).Decode(&v) != nil {
			w.WriteHeader(http.StatusBadRequest)
		}
	}
}

func readAll(limit int64) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if limit > 0 {
			r.Body = http.MaxBytesReader(w, r.Body, limit)
		}
		if _, err := io.ReadAll(r.Body); err != nil {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
		}
	}
}

// upload is a form with a file, followed by a text.
func upload(content string) Body {
	var b strings.Builder
	m := multipart.NewWriter(&b)
	f, _ := m.CreateFormFile("file", "list.csv")
	_, _ = io.WriteString(f, content)
	_ = m.WriteField("title", Marker)
	_ = m.Close()
	return Body{ContentType: m.FormDataContentType(), Data: b.String()}
}

func readUpload(limit int64) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if limit > 0 {
			r.Body = http.MaxBytesReader(w, r.Body, limit)
		}
		if r.ParseMultipartForm(mib/2) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = r.MultipartForm.RemoveAll()
	}
}

func readForm(limit int64) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if limit > 0 {
			r.Body = http.MaxBytesReader(w, r.Body, limit)
		}
		if r.ParseForm() != nil {
			w.WriteHeader(http.StatusBadRequest)
		}
	}
}

// onlyFile takes the part called file, and refuses others that it does not know.
func onlyFile(limit int64) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		m, err := r.MultipartReader()
		for err == nil {
			var p *multipart.Part
			if p, err = m.NextPart(); err != nil {
				break
			}
			switch p.FormName() {
			case "file":
				var file io.Reader = p
				if limit > 0 {
					file = http.MaxBytesReader(w, io.NopCloser(p), limit)
				}
				_, err = io.Copy(io.Discard, file)
			case "title":
			default:
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		}
		if err != io.EOF {
			w.WriteHeader(http.StatusBadRequest)
		}
	}
}

func TestLargeBody(t *testing.T) {
	object, form := JSON(map[string]string{"a": "b"}), Form(url.Values{"a": {"b"}})
	csv, raw := Body{ContentType: "text/csv", Data: "name\nanna\n"}, Body{ContentType: "application/octet-stream", Data: "abc"}
	lines := func(limit int) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			n := 0
			for s := bufio.NewScanner(r.Body); s.Scan(); {
				if n += len(s.Bytes()) + 1; s.Text() != "name" && s.Text() != "anna" || limit > 0 && n > limit {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
			}
		}
	}
	onlyLength := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.ContentLength > mib {
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				return
			}
			h(w, r)
		}
	}
	for name, tt := range map[string]struct {
		body Body
		h    http.HandlerFunc
		want string // "" is held, "early" is listed
	}{
		"JSON, no limit":                {object, readJSON(0), unlimitedBody},
		"a list in JSON, no limit":      {JSON([]int{1}), readJSON(0), unlimitedBody},
		"form, only that of ParseForm":  {form, readForm(0), unlimitedBody}, // which is 10 MiB
		"upload, no limit":              {upload("name\n"), readUpload(0), unlimitedBody},
		"only its file, no limit":       {upload("name\n"), onlyFile(0), unlimitedBody},
		"form with parts, no file":      {Body{ContentType: "multipart/form-data; boundary=x", Data: "--x\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nb\r\n--x--\r\n"}, readUpload(0), unlimitedBody},
		"CSV, no limit":                 {csv, lines(0), unlimitedBody},
		"raw, no limit":                 {raw, readAll(0), unlimitedBody},
		"only Content-Length":           {object, onlyLength(readJSON(0)), unlimitedBody},
		"with Content-Length, no limit": {object, onlyWith(readJSON(0)), unlimitedBody},
		"JSON":                          {object, readJSON(mib), ""},
		"form":                          {form, readForm(mib), ""},
		"upload":                        {upload("name\n"), readUpload(mib), ""},
		"only its file":                 {upload("name\n"), onlyFile(mib - 1000), ""},
		"CSV":                           {csv, lines(mib), ""},
		"raw":                           {raw, readAll(mib), ""},
		"Content-Length first":          {object, onlyLength(readJSON(mib)), ""},
		"Content-Length is needed":      {object, onlyWith(readJSON(mib)), ""},
		"a counter with a buffer":       {raw, counting, ""},
		// Refused before the limit, so nothing is known.
		"nothing is read": {object, func(w http.ResponseWriter, r *http.Request) {
			if r.ContentLength < 0 || r.ContentLength > mib {
				w.WriteHeader(http.StatusUnsupportedMediaType)
			}
		}, "early"},
		"the type is looked at": {raw, func(w http.ResponseWriter, r *http.Request) {
			b := make([]byte, 512)
			if n, _ := io.ReadFull(r.Body, b); n == len(b) {
				w.WriteHeader(http.StatusUnsupportedMediaType)
			}
		}, "early"},
		"a much lower limit": {object, readJSON(1000), "early"},
		"no length, no body": {object, func(w http.ResponseWriter, r *http.Request) {
			if r.ContentLength < 0 {
				w.WriteHeader(http.StatusLengthRequired)
			} else if r.ContentLength > mib {
				w.WriteHeader(http.StatusRequestEntityTooLarge)
			}
		}, "early"},
	} {
		r := check(taking(tt.body, tt.h))
		got := idsOf(r)
		if len(r.bodyEarly) > 0 && strings.Contains(r.String(), "or they refused it for another reason:\n  "+putBig+"\n") {
			got = "early"
		}
		if got != tt.want || tt.want == "" && len(r.bodyEarly) > 0 {
			t.Errorf("%s: want %q, got %q:\n%s", name, tt.want, got, r)
		}
	}
}

// onlyWith asks for a Content-Length.
func onlyWith(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength < 0 {
			w.WriteHeader(http.StatusLengthRequired)
			return
		}
		h(w, r)
	}
}

// counting reads a little more than its limit, because of its buffer.
func counting(w http.ResponseWriter, r *http.Request) {
	b, n := make([]byte, 32<<10), 0
	for {
		k, err := r.Body.Read(b)
		if n += k; n > mib {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		if err != nil {
			return
		}
	}
}

func TestLargeBodyNotTried(t *testing.T) {
	object := JSON(map[string]string{"a": "b"})
	with := func(change func(q *Request)) Spec {
		s := taking(object, readJSON(mib))
		q := s.Requests[putBig]
		change(&q)
		s.Requests[putBig] = q
		return s
	}
	unlimited := check(with(func(q *Request) { q.MaxBody = 0 })).heldOn[putBig]
	for name, tt := range map[string]struct {
		s    Spec
		list func(r *report) []string
		text string
	}{
		"no MaxBody": {with(func(q *Request) { q.MaxBody = 0 }), func(r *report) []string { return r.bodyNoLimit }, "Set Request.MaxBody:\n  PUT /send\n"},
		"no Body": {func() Spec {
			s := taking(Body{}, func(http.ResponseWriter, *http.Request) {})
			return s
		}(), func(r *report) []string { return r.bodyNone }, "because Requests has no Body for them:\n  PUT /send\n"},
		"too large": {with(func(q *Request) { q.MaxBody = 64*mib + 1 }), func(r *report) []string { return r.bodyTooLarge }, "because MaxBody is more than 64 MiB:\n  PUT /send\n"},
	} {
		r := check(tt.s)
		if !r.green() || !slices.Equal(tt.list(r), []string{putBig}) || r.heldOn[putBig] != unlimited || !strings.Contains(r.String(), tt.text) {
			t.Errorf("%s: listed %v:\n%s", name, tt.list(r), r)
		}
	}
	// 64 MiB is tried. The handler has no limit.
	s := taking(object, readJSON(0))
	s.Requests[putBig] = Request{Body: object, MaxBody: 64 * mib}
	if r := check(s); idsOf(r) != unlimitedBody {
		t.Errorf("64 MiB: got:\n%s", r)
	}
	// A network hides how much is read.
	a := newTiny()
	a.HandleFunc(putBig, a.in(readJSON(0)))
	server := httptest.NewServer(a)
	defer server.Close()
	s = a.spec()
	s.Target, s.Rules[putBig], s.Requests[putBig] = Loopback(server.URL), access.SignedIn, Request{Body: object, MaxBody: mib}
	s.Routes = a.Routes()
	if r := check(s); !r.green() || !slices.Equal(r.bodyNetwork, []string{putBig}) {
		t.Errorf("network: listed %v:\n%s", r.bodyNetwork, r)
	}
	wantOnly(t, with(func(q *Request) { q.MaxBody = 5 }), inconclusive, "MaxBody is smaller than the ordinary body")
	wantOnly(t, taking(object, func(w http.ResponseWriter, r *http.Request) {
		if readJSON(mib)(w, r); r.ContentLength > mib || r.ContentLength < 0 {
			panic("too much")
		}
	}), inconclusive, "a request with a very large body ended in an error")
}

// A slow computer may need more than five seconds for 64 MiB. Only tests with shorter are about
// the time.
func init() { largeTime = time.Minute }

func shorter(t *testing.T, d time.Duration) {
	t.Helper()
	old := largeTime
	largeTime = d
	t.Cleanup(func() { largeTime = old })
}

// After the first route that takes too long, no other one is tried, also not by Prove.
func TestLargeBodyTooSlow(t *testing.T) {
	shorter(t, 300*time.Millisecond) // enough to read 1 MiB, but not in small pieces with pauses
	slowly := func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, 1000)
		for {
			_, err := r.Body.Read(b)
			if err == io.EOF {
				return
			}
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			time.Sleep(time.Millisecond)
		}
	}
	afterwards := func(w http.ResponseWriter, r *http.Request) {
		if readJSON(mib)(w, r); r.ContentLength < 0 {
			time.Sleep(2 * largeTime)
		}
	}
	for name, h := range map[string]http.HandlerFunc{"while it reads": slowly, "after it read": afterwards} {
		large := 0
		count := func(w http.ResponseWriter, r *http.Request) {
			if r.ContentLength < 0 || r.ContentLength > mib {
				large++
			}
			readJSON(0)(w, r)
		}
		s := taking(JSON(record{"a": 1}), h)
		a := newTiny()
		a.HandleFunc(putBig, a.in(h))
		a.HandleFunc("PUT /zoo", a.in(count))
		s.Target, s.Routes = Handler(a), a.Routes()
		s.Rules["PUT /zoo"], s.Requests["PUT /zoo"] = access.SignedIn, s.Requests[putBig]
		r := check(s)
		if idsOf(r) != "?" || r.count(inconclusive) != 1 || !strings.Contains(r.String(), "PUT /send: a very large body took too long") ||
			large > 0 || !slices.Equal(r.bodySlow, []string{"PUT /zoo"}) || !r.slowBody {
			t.Errorf("%s: %d more, listed %v:\n%s", name, large, r.bodySlow, r)
		}
		if r := checkOnly(s, map[string]bool{"PUT /zoo": true}, true); !r.green() || large > 0 || len(r.bodySlow) != 1 {
			t.Errorf("%s: after a slow run: %d more:\n%s", name, large, r)
		}
	}
}

// Only one is sent at a time in the whole process.
func TestLargeBodiesTakeTurns(t *testing.T) {
	var now, most atomic.Int32
	h := func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength < 0 || r.ContentLength > mib {
			most.Store(max(most.Load(), now.Add(1)))
			defer now.Add(-1)
			time.Sleep(5 * time.Millisecond)
		}
		readJSON(mib)(w, r)
	}
	var all sync.WaitGroup
	for range 12 {
		all.Go(func() {
			if r := check(taking(JSON(record{"a": 1}), h)); !r.green() || r.slowBody {
				t.Errorf("got:\n%s", r)
			}
		})
	}
	if all.Wait(); most.Load() != 1 {
		t.Errorf("%d at once", most.Load())
	}
}

// The time begins when it is the turn of a body, and not while it waits for others.
func TestLargeBodyTimeBeginsWithItsTurn(t *testing.T) {
	oneLargeBody.Lock()
	b, began := &largeBody{}, make(chan func())
	go func() { began <- b.alone() }()
	time.Sleep(50 * time.Millisecond) // it waits by now; if not, this test cannot fail
	turn := time.Now()
	oneLargeBody.Unlock()
	done := <-began
	defer done()
	if early := turn.Add(largeTime).Sub(b.until); early > 0 {
		t.Errorf("the time began %v before the turn", early)
	}
}

// An application that answers first and reads on gets nothing more.
func TestLargeBodyAfterTheAnswer(t *testing.T) {
	var late atomic.Int64
	var all sync.WaitGroup
	over := make(chan struct{})
	s := taking(JSON(record{"a": 1}), func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength >= 0 && r.ContentLength < mib {
			return
		}
		body := r.Body
		all.Go(func() {
			<-over
			n, _ := io.Copy(io.Discard, body)
			late.Add(n)
		})
		w.WriteHeader(http.StatusAccepted)
	})
	r := check(s)
	close(over)
	if all.Wait(); late.Load() > 0 || !r.green() || !slices.Equal(r.bodyEarly, []string{putBig}) {
		t.Errorf("%d bytes, listed %v:\n%s", late.Load(), r.bodyEarly, r)
	}
}

func TestEndless(t *testing.T) {
	file := func(name string) string {
		return "\r\nContent-Disposition: form-data; name=\"f\"; FileName=\"" + name + "\"\r\n\r\nrow\r\n"
	}
	const text = "\r\nContent-Disposition: form-data; name=\"t\"\r\n\r\nhello\r\n"
	for _, tt := range []struct{ kind, data, before, fill string }{
		{"application/json; charset=utf-8", " {\"a\":1}", "{", " "},
		{"application/json", "[1]", "[", " "},
		{formType, "a=1", "a=1&gohardenx=", "a"},
		{"text/csv", "a;b\n1;2\n", "a;b\n1;2\n", "1;2\n"},
		{"text/csv", "a;b\r\n1;2", "a;b\r\n1;2\n", "1;2\n"},
		{"", "abc", "abc", "a"},
		{"multipart/form-data; boundary=x", "--x" + file("1") + "--x" + text + "--x--\r\n", "--x" + text + "--x" + file("1")[:len(file("1"))-2], "a"},
		{"multipart/form-data; boundary=x", "--x" + text + "--x--", "--x" + text + "--x\r\nContent-Disposition: form-data; name=\"gohardenx\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\na", "a"},
		{"multipart/form-data; boundary=x", "no part", "no part", "a"},
		{"multipart/form-data", "no boundary", "no boundary", "a"},
	} {
		if before, fill := (Body{ContentType: tt.kind}).endless(tt.data); before != tt.before || fill != tt.fill {
			t.Errorf("%s, %q: got %q and %q", tt.kind, tt.data, before, fill)
		}
	}
}

// What is read is the beginning and then the same again and again, whatever the buffer.
func TestLargeBodyReader(t *testing.T) {
	want := "name\nanna\n" + strings.Repeat("anna\n", 40000)
	for _, size := range []int{1, 7, 4096, 100000} {
		req, err := http.NewRequest(http.MethodPut, "http://localhost/", nil)
		if err != nil {
			t.Fatal(err)
		}
		b := &largeBody{most: int64(len(want)), until: time.Now().Add(time.Minute)}
		b.replace(req, Body{ContentType: "text/csv"}, "name\nanna\n")
		var got strings.Builder
		_, err = io.CopyBuffer(&got, struct{ io.Reader }{req.Body}, make([]byte, size))
		if !errors.Is(err, errLargeBody) || got.String() != want || b.read != b.most {
			t.Errorf("by %d: %v, %d bytes", size, err, got.Len())
		}
	}
}
