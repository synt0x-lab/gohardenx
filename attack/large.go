package attack

import (
	"errors"
	"mime"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

// Very large bodies. The application should stop reading at its limit. So the attack sends a
// body that never ends, and counts what is read. Nothing of it is stored here: it is made
// while the application reads.

const (
	mostBody = 64 << 20 // a larger MaxBody is not tried
	// A reader takes more than it needs, because it fills its buffer.
	oneBuffer = 64 << 10
)

// largeTime is the time for one request. Tests lower it.
var largeTime = 5 * time.Second

// oneLargeBody allows one such request at a time in the whole process, because tests run in
// parallel and the application may keep what it reads.
var oneLargeBody sync.Mutex

var errLargeBody = errors.New("gohardenx: the attack sends no more")

// largeBody is the body of one request.
type largeBody struct {
	most     int64 // it ends here, with an error
	declared bool  // with a Content-Length

	mu           sync.Mutex // the application may read on after it answered
	before, fill string
	ordinary     int // the length of the body that it replaces
	read         int64
	until        time.Time
	slow, closed bool
}

func (b *largeBody) Read(out []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.closed && time.Now().After(b.until) {
		b.slow = true
	}
	if b.closed || b.slow || b.read >= b.most {
		return 0, errLargeBody
	}
	out = out[:min(int64(len(out)), b.most-b.read)]
	for n := 0; n < len(out); {
		at := b.read + int64(n) - int64(len(b.before))
		if at < 0 {
			n += copy(out[n:], b.before[len(b.before)+int(at):])
		} else {
			n += copy(out[n:], b.fill[at%int64(len(b.fill)):])
		}
	}
	b.read += int64(len(out))
	return len(out), nil
}

func (b *largeBody) Close() error { return nil }

// replace puts the body into a request in place of this one, which it continues.
func (b *largeBody) replace(req *http.Request, body Body, data string) {
	b.ordinary = len(data)
	b.before, b.fill = body.endless(data)
	b.fill = strings.Repeat(b.fill, 1+oneBuffer/len(b.fill))
	req.Body, req.ContentLength, req.GetBody = b, -1, nil
	if b.declared {
		req.ContentLength = b.most + 1
	} else {
		req.TransferEncoding = []string{"chunked"}
	}
}

// alone waits until no other test sends such a body. The time runs from then on.
func (b *largeBody) alone() (done func()) {
	oneLargeBody.Lock()
	b.mu.Lock()
	defer b.mu.Unlock()
	b.until = time.Now().Add(largeTime)
	return func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.closed, b.slow = true, b.slow || time.Now().After(b.until)
		oneLargeBody.Unlock()
	}
}

// endless returns how the body begins and what can follow without an end, so that a reader
// has no reason to stop before its limit.
func (b Body) endless(data string) (before, fill string) {
	kind, params, _ := mime.ParseMediaType(b.ContentType)
	switch {
	case b.kind() == jsonBody:
		return strings.TrimSpace(data)[:1], " "
	case b.kind() == formBody:
		return data + "&gohardenx=", "a"
	case kind == "multipart/form-data" && params["boundary"] != "":
		return endlessFile(data, "--"+params["boundary"])
	}
	return endlessText(data)
}

// endlessText repeats the last one of several lines.
func endlessText(data string) (before, fill string) {
	text := strings.TrimRight(data, "\r\n")
	if i := strings.LastIndexByte(text, '\n'); i >= 0 {
		return text + "\n", text[i+1:] + "\n"
	}
	return data, "a"
}

// endlessFile puts the last file of a form to the end, and lets it go on. If there is none,
// it adds one.
func endlessFile(data, boundary string) (before, fill string) {
	parts := strings.Split(data, boundary)
	end := len(parts) - 1
	if end < 1 {
		return endlessText(data)
	}
	parts = parts[:end] // what follows the last boundary is the end of the form
	file := "\r\nContent-Disposition: form-data; name=\"gohardenx\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\na"
	for i := len(parts) - 1; i > 0; i-- {
		head, _, _ := strings.Cut(strings.ReplaceAll(parts[i], "\r\n", "\n"), "\n\n")
		if strings.Contains(strings.ToLower(head), "filename") {
			file = strings.TrimSuffix(strings.TrimSuffix(parts[i], "\n"), "\r")
			parts = slices.Delete(parts, i, i+1)
			break
		}
	}
	head, content, ok := strings.Cut(file, "\r\n\r\n")
	if !ok {
		head, content = file, ""
	}
	content, fill = endlessText(content)
	return strings.Join(parts, boundary) + boundary + head + "\r\n\r\n" + content, fill
}

// attackLarge sends a body that is larger than MaxBody, as the first actor who may use the
// route: once without saying how long it is, and once with Content-Length.
func (r *runner) attackLarge(pl plan, got []success) {
	p, q := pl.pattern, pl.request
	why := &r.report.bodyNoLimit
	switch {
	case q.MaxBody == 0:
	case r.spec.Target.addr != "":
		why = &r.report.bodyNetwork
	case strings.TrimSpace(q.Body.Data) == "":
		why = &r.report.bodyNone
	case q.MaxBody > mostBody:
		why = &r.report.bodyTooLarge
	case len(got) == 0:
		return // a finding says that nobody got through
	case r.report.slowBody:
		why = &r.report.bodySlow
	default:
		why = nil
	}
	if why != nil {
		note(why, p.String())
		return
	}
	c, limited := got[0].cell, false
	for _, declared := range []bool{false, true} {
		body := &largeBody{most: q.MaxBody + oneBuffer, declared: declared}
		c.as, c.large = onLargeBody, body
		out := r.request(pl, c, nil, nil)
		body.mu.Lock()
		read, slow := body.read, body.slow
		body.mu.Unlock()
		r.report.slowBody = r.report.slowBody || slow
		prob := out.problem
		switch {
		case prob != nil:
		case int64(body.ordinary) > q.MaxBody:
			prob = &problem{title: "MaxBody is smaller than the ordinary body", reason: "give the largest body that the route may take, in bytes"}
		case read >= body.most:
			f := proven(unlimitedBody, p.String())
			how := "a body without Content-Length"
			if declared {
				how = "a body with its Content-Length"
			}
			f.what = []string{how}
			f.advised, f.evidence = true, "the application read more than MaxBody of "+how+", and would have read on; limit it, for example with http.MaxBytesReader"
			f.repeat = p.String() + " as " + c.name + ", with a body that is larger than MaxBody (credentials omitted)"
			r.report.add(f, c.name, "", out.status)
			return
		case slow:
			prob = &problem{title: "a very large body took too long", status: out.status,
				reason: "the attack stopped after five seconds, before the application had read more than MaxBody; no other route is tried with one in this run"}
		case cannotJudge(out.status):
			prob = failedFor("a request with a very large body", out.status)
		}
		if prob != nil {
			r.undecided(p, *prob, c.name)
			return
		}
		// Who stops much earlier did not stop because of the limit.
		limited = limited || read > int64(len(body.before)) && read >= q.MaxBody/2
	}
	if !limited {
		note(&r.report.bodyEarly, p.String())
		return
	}
	r.report.hold(p.String(), false)
}
