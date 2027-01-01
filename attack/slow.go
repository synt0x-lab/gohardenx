package attack

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Slow clients. A server that waits for ever keeps a connection, and what belongs to it, for each client
// that stops in the middle. A few thousand of those cost the attacker nothing. Nobody needs a login for it:
// the server waits before it knows who that is.

// SlowClients is a value of NotChecked.Check.
const SlowClients = "SlowClients"

// slowClient is one way to stop in the middle.
type slowClient struct {
	id     string
	named  string // in the list of limits
	advice string
	repeat string
}

var slowClients = []slowClient{
	{slowHeaders, "for the headers of a request", "Set ReadHeaderTimeout or ReadTimeout of http.Server, or use guard.Server",
		"without the empty line after the headers"},
	{slowBody, "for the headers and the body", "Set ReadTimeout of http.Server, or use guard.Server. ReadHeaderTimeout does not cover the body, and it does not matter whether the application reads that",
		"with Content-Length: 2, and send only one byte"},
	{slowAnswer, "for the answer", "Set WriteTimeout of http.Server, or use guard.Server",
		"and read nothing of the answer; if that is short, send the request again and again until the server waits"},
	{idleClient, "between two requests", "Set IdleTimeout or ReadTimeout of http.Server, or use guard.Server",
		"then read the answer, and send nothing more"},
}

// attackSlowly opens connections to the server itself, and stops in the middle of a request. The page is
// that of LoginCheck, and nobody is signed in.
func (r *runner) attackSlowly() {
	s := r.spec.Target.server
	if why := r.spec.skipReason(SlowClients); why != "" {
		note(&r.report.skipped, SlowClients+": "+why)
		return
	}
	if s == nil {
		return
	}
	p := r.logins[0].pattern
	request, prob := r.asVisitor(p)
	if prob != nil {
		r.undecided(p, *prob, "")
		return
	}
	plain, withBody := asSent(request, ""), asSent(request, "ab")
	if plain == nil || withBody == nil {
		r.undecided(p, problem{title: "the request cannot be sent to the server", reason: "the pattern or a header is not valid in HTTP/1.1"}, "")
		return
	}

	l := newWires()
	end := l.serve(s)
	idle, closes := l.ordinary(request, plain)
	if idle == nil {
		err := end()
		reason := "it may need a real TCP connection, for example in ConnContext, or speak only HTTP/2. " +
			"If that is right, add SlowClients to NotChecked, with a reason; its time limits are then not checked"
		if errors.Is(err, http.ErrServerClosed) {
			reason = "Serve returned: http: Server closed. Give attack.Server a server that nobody has closed"
		}
		r.misconfigured("the server does not answer over a connection in memory", reason)
		return
	}

	// Side by side, because each that has no limit takes a second.
	results := make([]slowResult, len(slowClients))
	var all sync.WaitGroup
	for i, client := range slowClients {
		all.Go(func() {
			if client.id == idleClient {
				defer idle.hangUp()
				results[i] = idle.waitsForNext(closes)
				return
			}
			c := l.dial()
			if c == nil {
				return
			}
			defer c.hangUp()
			switch client.id {
			case slowHeaders:
				c.send(plain[:len(plain)-len("\r\n")])
				results[i] = c.waitsForRest()
			case slowBody:
				c.takeAll()
				c.send(withBody[:len(withBody)-1])
				results[i] = c.waitsForRest()
			case slowAnswer:
				c.stopTaking()
				c.send(plain)
				results[i] = c.waitsForTaking()
			}
		})
	}
	all.Wait()
	_ = end()
	for i, client := range slowClients {
		r.judgeSlow(p, client, results[i], s)
	}
}

// timeLimits are the four fields of http.Server that slow clients meet.
type timeLimits [4]time.Duration

// limitsOf returns those of a server, or none.
func limitsOf(s *http.Server) timeLimits {
	if s == nil {
		return timeLimits{}
	}
	return timeLimits{s.ReadHeaderTimeout, s.ReadTimeout, s.WriteTimeout, s.IdleTimeout}
}

// asVisitor returns the request that the attacks send to a LoginCheck without a login.
func (r *runner) asVisitor(p pattern) (*http.Request, *problem) {
	var sent *http.Request
	target := r.spec.Target
	r.spec.Target.do = func(req *http.Request) exchange {
		sent = req.Clone(context.Background())
		return target.do(req)
	}
	defer func() { r.spec.Target = target }()
	_, prob := r.openLogin(session{}, p)
	return sent, prob
}

// asSent returns the bytes of a request over HTTP/1.1, or nil.
func asSent(req *http.Request, body string) []byte {
	req = req.Clone(context.Background())
	req.Body, req.ContentLength = http.NoBody, 0
	if body != "" {
		req.Body, req.ContentLength = io.NopCloser(strings.NewReader(body)), int64(len(body))
	}
	var b bytes.Buffer
	if req.Write(&b) != nil {
		return nil
	}
	return b.Bytes()
}

// ordinary sends the request and reads the answer. Without one, a connection that the server closes at once
// would look like a good one, so it returns nil then. closes reports whether the server has said that it
// will close the connection.
func (l *wires) ordinary(req *http.Request, sent []byte) (c *wire, closes bool) {
	if c = l.dial(); c == nil {
		return nil, false
	}
	c.send(sent)
	from := bufio.NewReader(taker{c, time.Now().Add(slowPatience)})
	for {
		res, err := http.ReadResponse(from, req)
		if err == nil && res.StatusCode < 200 && res.StatusCode != http.StatusSwitchingProtocols {
			continue // such as 103, before the answer itself
		}
		if err == nil {
			_, err = io.Copy(io.Discard, res.Body)
			_ = res.Body.Close()
		}
		if err != nil || res.StatusCode < 200 {
			c.hangUp()
			return nil, false
		}
		return c, res.Close
	}
}

// slowResult is what became of one slow client.
type slowResult struct {
	how   fate
	limit time.Duration
}

// waitsForRest is about the headers and the body. The server must have taken what was sent.
func (c *wire) waitsForRest() slowResult {
	how, limit := c.ends(&c.read, c.tookAll)
	return slowResult{how: how, limit: limit}
}

func (c *wire) waitsForTaking() slowResult {
	how, limit := c.ends(&c.write, func() bool { return true })
	return slowResult{how: how, limit: limit}
}

// waitsForNext begins after an answer. While its handler runs, the server already reads, to notice when the
// client is gone, and that has no limit. It can also begin to read later than it answers. But it has set
// the limit of that before the handler started, so only one that is set after the answer counts.
func (c *wire) waitsForNext(closes bool) slowResult {
	how, limit := c.ends(&c.read, func() bool { return c.read.set > c.wrote })
	if how == closedItself && closes {
		return slowResult{how: hasLimit}
	}
	return slowResult{how: how, limit: limit}
}

// tookAll is called with the lock.
func (c *wire) tookAll() bool { return len(c.request) == 0 }

// judgeSlow puts a result into the report.
func (r *runner) judgeSlow(p pattern, client slowClient, got slowResult, s *http.Server) {
	unclear := func(reason string) {
		r.undecided(p, problem{title: "cannot tell whether the server has a time limit " + client.named, reason: reason}, "")
	}
	switch got.how {
	case waitsForEver:
		f := proven(client.id, p.String())
		f.advised, f.evidence = true, "the server waited, and had set no time limit. "+client.advice
		f.repeat = "over a connection of your own, without a login: " + p.String() + ", " + client.repeat
		r.report.add(f, "", "", 0)
	case hasLimit:
		text := "closed after the answer"
		if got.limit > 0 {
			text = asConfigured(got.limit, s).String()
		}
		r.report.slowOn = p.String()
		r.report.slowLimits = append(r.report.slowLimits, client.named+": "+text)
		r.report.hold(p.String(), false)
	case closedItself:
		unclear("the server closed the connection, and no time limit had run out")
	case startsAgain:
		unclear("the server sets a new limit each time one has run out")
	default:
		unclear("it did not come to wait for the client within ten seconds")
	}
}

// asConfigured returns the field of the server that has led to a limit. The limit itself is a little less,
// because some time has passed when the server sets it.
func asConfigured(limit time.Duration, s *http.Server) time.Duration {
	for _, d := range limitsOf(s) {
		if limit <= d && d-limit < time.Second && d-limit <= d/10 {
			return d
		}
	}
	return limit.Round(time.Millisecond)
}
