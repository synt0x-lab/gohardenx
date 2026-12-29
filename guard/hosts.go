package guard

import (
	"context"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/synt0x-lab/gohardenx/internal/seam"
)

// answerFor adds the names of Basics.Hosts. Without one, every host is answered.
func (g *handler) answerFor(hosts []string, add func(string, ...any)) {
	written := map[string]string{} // by the host that a browser sends
	for _, h := range hosts {
		sent, why := wrongHost(h)
		if first, twice := written[sent]; why == "" && twice {
			why = "it is there twice"
			if first != h {
				why = `it is the same as "` + first + `"`
			}
		}
		if why != "" {
			add("Hosts %q: %s", h, why)
			continue
		}
		written[sent] = h
		if g.hosts == nil {
			g.hosts = map[string]bool{}
		}
		g.hosts[sent] = true
	}
}

// wrongHost returns the host as a browser sends it, or why no browser sends one like this.
func wrongHost(host string) (sent, why string) {
	const form = `write only the name, such as "app.example.com"`
	_, err := netip.ParseAddr(host)
	switch {
	case host == "":
		return "", "it is empty; " + form
	case strings.Contains(host, "*"):
		return "", `there are no patterns; name each host, such as "app.example.com"`
	case strings.Contains(host, "/"):
		return "", "it has a scheme or a path; " + form
	case err == nil && strings.Contains(host, ":"):
		return "", "write an IPv6 address in brackets, such as [::1]"
	case strings.Contains(host, ":") && host[0] != '[', strings.Contains(host, "]:"):
		return "", "the port makes no difference; " + form
	}
	return sentName(host)
}

// sentName is sentHost for a host with the brackets of an IPv6 address.
func sentName(host string) (sent, why string) {
	brackets := len(host) > 2 && host[0] == '[' && host[len(host)-1] == ']'
	name := host
	if brackets {
		name = host[1 : len(host)-1]
	}
	sent, why = sentHost(name)
	if why == "" && (brackets != strings.HasPrefix(sent, "[") || brackets && strings.HasSuffix(name, ".")) {
		return "", "the name of the host is not valid"
	}
	return sent, why
}

// askedHost returns the host of a request in the form of handler.hosts, or "" if it is none.
func askedHost(host string) string {
	if i := strings.LastIndexByte(host, ':'); i >= 0 && !strings.HasSuffix(host, "]") {
		if strings.Trim(host[i+1:], "0123456789") != "" {
			return ""
		}
		host = host[:i]
	}
	sent, _ := sentName(host)
	return sent
}

// answers checks the host. If it returns false, it has written the answer. off is about the route.
func (g *handler) answers(w http.ResponseWriter, r *http.Request, off bool) bool {
	if g.hosts == nil {
		return true
	}
	if off {
		seam.HostUnchecked(r)
		return true
	}
	if !g.uses(host, false) || g.hosts[r.Host] || g.hosts[askedHost(r.Host)] {
		return true
	}
	if !seam.HostRefused(r) { // the report of the attacks says it better
		g.strange.write(r.Context(), g.log, r.Host)
	}
	g.refuse(w, r, http.StatusMisdirectedRequest)
	return false
}

// strangeHosts writes hosts that were refused to the log, because that is the only way to find out
// which name a proxy sends. Everybody can send any host, so in an hour it writes each only once, and not
// many. The last line then says that there were more.
type strangeHosts struct {
	mu    sync.Mutex
	since time.Time
	seen  map[string]bool
}

const (
	mostStrange = 10
	longestHost = 255 // no name is longer
)

func (s *strangeHosts) write(ctx context.Context, log *slog.Logger, host string) {
	host = printable(host)
	n := s.count(host, time.Now())
	if n == 0 {
		return
	}
	if log == nil {
		log = slog.Default()
	}
	if n > mostStrange {
		log.WarnContext(ctx, "guard: requests for more hosts were refused, and the log does not show them before the next hour", "shown", mostStrange)
		return
	}
	log.WarnContext(ctx, "guard: a request was refused, because Basics.Hosts does not have its host", "host", host)
}

// count returns how many hosts there were in this hour, or 0 if the log has nothing to say about this
// one.
func (s *strangeHosts) count(host string, now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seen == nil || now.Sub(s.since) >= time.Hour {
		s.since, s.seen = now, map[string]bool{}
	}
	if s.seen[host] || len(s.seen) > mostStrange {
		return 0
	}
	s.seen[host] = true
	return len(s.seen)
}

// printable makes sure that the host stays one short word in every log.
func printable(host string) string {
	end := ""
	if len(host) > longestHost {
		host, end = host[:longestHost], "..."
	}
	return strings.Map(func(c rune) rune {
		if c <= ' ' || c >= 127 {
			return '?'
		}
		return c
	}, host) + end
}
