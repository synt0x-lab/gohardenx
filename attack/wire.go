package attack

import (
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"syscall"
	"time"
)

// wire is a connection in memory between the attacks and an http.Server. The attacks see what the server
// waits for and which time limit it has set for that. They can say that the time is over, so nobody has
// to wait for the limit itself, and it need not be shortened for the test.
type wire struct {
	mu      sync.Mutex
	changed chan struct{} // closed with each change, and then replaced
	step    int           // counts what the server does, to know what came first

	request []byte // on its way to the server
	gone    bool   // the client is
	answer  []byte // on its way to the client
	stopped bool   // the client takes nothing more
	dropped bool   // it takes everything, and nobody looks at it
	closed  bool   // by the server

	read, write side

	wrote int // the step in which the server began its last Write, or 0
}

// side is one direction, as the server uses it.
type side struct {
	waits   int           // the step in which the server began to wait, or 0
	set     int           // the step in which it set the limit
	until   time.Time     // zero without a limit
	limit   time.Duration // the time that until was away; not more than 0 is no limit, but the wish to stop
	over    bool          // the attacks say that the time is
	counted bool
	ranOut  time.Duration // all limits that ran out
}

func newWire() *wire { return &wire{changed: make(chan struct{})} }

func (c *wire) change() {
	close(c.changed)
	c.changed = make(chan struct{})
}

// wait returns after a change, or at that time. A zero time is never.
func (c *wire) wait(until time.Time) {
	changed := c.changed
	c.mu.Unlock()
	defer c.mu.Lock()
	if until.IsZero() {
		<-changed
		return
	}
	timer := time.NewTimer(time.Until(until))
	defer timer.Stop()
	select {
	case <-changed:
	case <-timer.C:
	}
}

func (s *side) passed() bool { return s.over || !s.until.IsZero() && !time.Now().Before(s.until) }

// fails counts a limit once, however often the server tries again.
func (s *side) fails() error {
	if !s.counted && s.limit > 0 {
		s.counted, s.ranOut = true, s.ranOut+s.limit
	}
	return os.ErrDeadlineExceeded
}

// begin says that the server waits, until the returned function is called.
func (c *wire) begin(s *side) (end func()) {
	c.step++
	s.waits = c.step
	c.change()
	return func() {
		s.waits = 0
		c.change()
	}
}

// Read is for the server, like all methods with a capital letter.
func (c *wire) Read(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(b) == 0 {
		return 0, nil
	}
	defer c.begin(&c.read)()
	for {
		switch {
		case c.closed:
			return 0, net.ErrClosed
		case c.read.passed():
			return 0, c.read.fails()
		case len(c.request) > 0:
			n := copy(b, c.request)
			c.request = c.request[n:]
			return n, nil
		case c.gone:
			return 0, io.EOF
		}
		c.wait(c.read.until)
	}
}

func (c *wire) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	defer c.begin(&c.write)()
	c.wrote = c.step
	for {
		switch {
		case c.closed:
			return 0, net.ErrClosed
		case c.write.passed():
			return 0, c.write.fails()
		case c.gone:
			return 0, syscall.EPIPE
		case !c.stopped && len(c.answer) < answerSize:
			if !c.dropped {
				c.answer = append(c.answer, b...)
			}
			return len(b), nil
		}
		c.wait(c.write.until)
	}
}

func (c *wire) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	c.closed = true
	c.change()
	return nil
}

func (c *wire) SetDeadline(t time.Time) error { return c.limit(t, &c.read, &c.write) }

func (c *wire) SetReadDeadline(t time.Time) error { return c.limit(t, &c.read) }

func (c *wire) SetWriteDeadline(t time.Time) error { return c.limit(t, &c.write) }

func (c *wire) limit(until time.Time, sides ...*side) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	c.step++
	for _, s := range sides {
		s.set, s.until, s.limit, s.over, s.counted = c.step, until, 0, false, false
		if !until.IsZero() {
			s.limit = time.Until(until)
		}
	}
	c.change()
	return nil
}

func (c *wire) LocalAddr() net.Addr { return serverAddr }

// RemoteAddr is the one of Handler.
func (c *wire) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1234} }

var serverAddr = &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 80}

// send is for the attacks, like all that follows.
func (c *wire) send(b []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.request = append(c.request, b...)
	c.change()
}

func (c *wire) stopTaking() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stopped = true
}

// takeAll is for a client that is slow only with what it sends. If it did not take a large answer, the
// server would wait for that.
func (c *wire) takeAll() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dropped = true
}

// hangUp ends the connection for the client, and waits until the server has closed it too.
func (c *wire) hangUp() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gone = true
	c.change()
	for giveUp := time.Now().Add(slowPatience); !c.closed && time.Now().Before(giveUp); {
		c.wait(giveUp)
	}
}

// taker reads the answer.
type taker struct {
	*wire
	until time.Time
}

func (t taker) Read(b []byte) (int, error) {
	c := t.wire
	c.mu.Lock()
	defer c.mu.Unlock()
	for {
		switch {
		case len(c.answer) > 0:
			n := copy(b, c.answer)
			c.answer = c.answer[n:]
			c.change()
			return n, nil
		case c.closed:
			return 0, io.EOF
		case !time.Now().Before(t.until):
			return 0, os.ErrDeadlineExceeded
		}
		c.wait(t.until)
	}
}

// fate is what became of a connection on which the client does nothing more.
type fate int

const (
	neverWaited fate = iota // in time
	waitsForEver
	hasLimit     // and closes the connection when that has run out
	closedItself // without a limit that ran out
	startsAgain  // sets a new limit each time
)

// How long the attacks wait. net/http sets a limit before it waits, so also a slow computer does not make
// a good server look bad. The first time is for an application that sets one from another goroutine.
var (
	slowSure     = time.Second      // nobody sets a limit any more
	slowPatience = 10 * time.Second // for the server to get somewhere, as in answerTime
)

const mostLimits = 10

// ends watches one side until it is clear what becomes of the connection. ready reports whether the
// server waits for what the attack is about.
func (c *wire) ends(s *side, ready func() bool) (fate, time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	giveUp := time.Now().Add(slowPatience)
	var since time.Time // it has waited without a limit
	var same int        // that wait
	for limits := 0; ; {
		if c.closed {
			if s.ranOut > 0 {
				return hasLimit, s.ranOut
			}
			return closedItself, 0
		}
		now, next := time.Now(), giveUp
		switch waits := s.waits > 0 && !s.passed() && ready(); {
		case !waits:
			if !now.Before(giveUp) {
				return neverWaited, 0
			}
		case !s.until.IsZero():
			if limits++; limits > mostLimits {
				return startsAgain, 0
			}
			s.over, giveUp = true, now.Add(slowPatience)
			c.change()
			continue
		default:
			if s.waits != same {
				since, same = now, s.waits
			}
			if next = since.Add(slowSure); !now.Before(next) {
				return waitsForEver, 0
			}
		}
		c.wait(next)
	}
}

// wires is a net.Listener for connections in memory.
type wires struct {
	next chan *wire
	done chan struct{} // closed with the listener
	once sync.Once

	mu  sync.Mutex
	all []*wire
}

func newWires() *wires { return &wires{next: make(chan *wire), done: make(chan struct{})} }

func (l *wires) Accept() (net.Conn, error) {
	select {
	case c := <-l.next:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *wires) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *wires) Addr() net.Addr { return serverAddr }

// dial returns nil if the server takes no connection any more.
func (l *wires) dial() *wire {
	c := newWire()
	l.mu.Lock()
	l.all = append(l.all, c)
	l.mu.Unlock()
	select {
	case l.next <- c:
		return c
	case <-l.done:
		return nil
	}
}

// serve lets the server use the listener. The returned function ends that, and says why it has ended
// before, if it did. The server itself is not closed.
func (l *wires) serve(s *http.Server) (end func() error) {
	ended := make(chan struct{})
	var err error
	go func() {
		defer close(ended)
		defer func() {
			_ = recover() // a hook of the application runs here too; its text may hold secrets
			l.mu.Lock()
			defer l.mu.Unlock()
			for _, c := range l.all { // nobody serves them, if the hook has stopped it
				_ = c.Close()
			}
		}()
		err = s.Serve(l)
	}()
	return func() error {
		_ = l.Close()
		<-ended
		return err
	}
}
