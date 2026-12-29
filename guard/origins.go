package guard

import (
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// trust adds the origins that may send every request. http.CrossOriginProtection compares them with
// the header letter by letter, and takes many that no browser ever sends. Each of these is a mistake
// here: somebody relies on it.
func (g *handler) trust(origins []string, add func(string, ...any)) {
	for _, o := range origins {
		why := wrongOrigin(o)
		if why == "" && slices.Contains(g.about.Origins, o) {
			why = "it is there twice"
		}
		if why != "" {
			add("TrustedOrigins %q: %s", o, why)
			continue
		}
		if err := g.sites.AddTrustedOrigin(o); err != nil {
			add("TrustedOrigins %q: %v", o, err)
		}
		g.about.Origins = append(g.about.Origins, o)
	}
}

var (
	hostName = regexp.MustCompile(`^[a-z0-9_-]{1,63}(\.[a-z0-9_-]{1,63})*$`)
	// Browsers read a name with such an end as an IPv4 address.
	numberEnd = regexp.MustCompile(`(^|\.)([0-9]+|0x[0-9a-f]*)$`)
)

// wrongOrigin says why no browser sends exactly this origin, or why it is not safe to trust it.
func wrongOrigin(origin string) string {
	const form = `an origin is http or https with a host, and a port if it is not the usual one, such as "https://app.example.com"`
	switch {
	case origin == "null":
		return "a browser also sends it for a page of an attacker, for example from a sandbox"
	case strings.Contains(origin, "*"):
		return `there are no patterns; name each origin, such as "https://app.example.com"`
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" {
		return form
	}
	host, why := sentHost(u.Hostname())
	if why != "" {
		return why
	}
	port := ""
	if p := u.Port(); p != "" {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 {
			return "the port must be from 1 to 65535"
		}
		if u.Scheme == "http" && n != 80 || u.Scheme == "https" && n != 443 {
			port = ":" + strconv.FormatUint(n, 10)
		}
	}
	if sent := u.Scheme + "://" + host + port; sent != origin {
		return "write the origin as a browser sends it: " + sent
	}
	return ""
}

// sentHost returns the host as a browser sends it, or why there is none.
func sentHost(host string) (sent, why string) {
	if strings.ContainsFunc(host, func(c rune) bool { return c > 127 }) {
		return "", `write the name in the form that browsers send, which has only ASCII letters and a part that begins with "xn--"`
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	switch a, err := netip.ParseAddr(host); {
	case err == nil && a.Is4():
		return host, ""
	case err == nil && a.Zone() == "" && !a.Is4In6():
		return "[" + a.String() + "]", ""
	case err == nil, strings.Contains(host, ":"), numberEnd.MatchString(host):
		return "", "the IP address is not one that a browser sends"
	case !hostName.MatchString(host):
		return "", "the name of the host is not valid"
	}
	return host, ""
}
