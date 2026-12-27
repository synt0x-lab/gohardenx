package attack

import (
	"html"
	"net/http"
	"slices"
	"strings"
)

// policies are what a page says about itself, in its headers and its head.
type policies struct {
	header   http.Header
	inHead   []string // the policies in meta elements that count
	referrer string   // of the last meta element that counts, or ""
}

// pagePolicies reads the meta elements of an HTML page that a browser obeys. If in
// doubt, an element does not count: a policy too few is reported, and somebody looks.
//
// The head is over at the first thing that does not belong there. What stands in a
// comment or inside another element does not count, and neither does a policy for
// scripts after the first script, which it would not limit.
//
// An element that sends full addresses counts everywhere, because a browser obeys it in
// the body too.
func pagePolicies(h http.Header, body string) policies {
	p := policies{header: h}
	rest := p.readHead(strings.TrimPrefix(body, "\ufeff"))
	for names := lower(rest); ; {
		at := strings.Index(names, "<meta")
		if at < 0 {
			return p
		}
		rest, names = rest[at:], names[at:]
		if _, attrs, _, ok := startTag(rest); ok && referrerIn(attrs) == "unsafe-url" {
			p.referrer = "unsafe-url"
		}
		rest, names = rest[1:], names[1:]
	}
}

// readHead returns what follows the last part that surely belongs to the head.
func (p *policies) readHead(rest string) string {
	scripted := false
	for {
		rest = strings.TrimLeft(rest, " \t\r\n\f")
		switch {
		case strings.HasPrefix(rest, "<!--"):
			comment, after, ok := strings.Cut(rest[4:], "-->")
			if !ok || strings.HasPrefix(comment, ">") || strings.HasPrefix(comment, "->") || strings.Contains(comment, "--!>") {
				return rest // a browser ends such a comment earlier
			}
			rest = after
			continue
		case strings.HasPrefix(rest, "<!"), strings.HasPrefix(rest, "<?"):
			_, after, ok := strings.Cut(rest, ">")
			if !ok {
				return rest
			}
			rest = after
			continue
		}
		name, attrs, after, ok := startTag(rest)
		if !ok {
			return rest // text, an end tag, or a tag that does not end
		}
		rest = after
		switch name {
		case "html", "head", "base", "link":
		case "meta":
			if lower(attrs["http-equiv"]) == "content-security-policy" && !scripted {
				p.inHead = append(p.inHead, attrs["content"])
			}
			if v := referrerIn(attrs); v != "" {
				p.referrer = v
			}
		case "title", "style", "script":
			scripted = scripted || name == "script"
			after, ok := afterEnd(rest, name)
			if !ok {
				return rest
			}
			rest = after
		default: // the body begins, or it is an element whose content does not count
			return rest
		}
	}
}

// referrerIn returns the known policy that a meta element sets, or "".
func referrerIn(attrs map[string]string) string {
	if lower(attrs["name"]) != "referrer" {
		return ""
	}
	v := lower(attrs["content"])
	if known, ok := oldReferrerPolicies[v]; ok {
		return known
	}
	if slices.Contains(referrerPolicies, v) {
		return v
	}
	return ""
}

// startTag reads a start tag and its attributes. Of two with one name, the first counts.
func startTag(s string) (name string, attrs map[string]string, rest string, ok bool) {
	const space = " \t\r\n\f"
	letter := func(c byte) bool { return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' }
	if len(s) < 2 || s[0] != '<' || !letter(s[1]) {
		return "", nil, "", false
	}
	end := strings.IndexAny(s, space+"/>")
	if end < 0 {
		return "", nil, "", false
	}
	name, s, attrs = lower(s[1:end]), s[end:], map[string]string{}
	for {
		s = strings.TrimLeft(s, space+"/")
		if s == "" {
			return "", nil, "", false
		}
		if s[0] == '>' {
			return name, attrs, s[1:], true
		}
		end := strings.IndexAny(s[1:], space+"/>=") // a "=" at the beginning is a part of the name
		if end < 0 {
			return "", nil, "", false
		}
		key, value := lower(s[:end+1]), ""
		s = strings.TrimLeft(s[end+1:], space)
		if strings.HasPrefix(s, "=") {
			s = strings.TrimLeft(s[1:], space)
			switch {
			case s == "":
				return "", nil, "", false
			case s[0] == '"' || s[0] == '\'':
				if value, s, ok = strings.Cut(s[1:], s[:1]); !ok {
					return "", nil, "", false
				}
			default:
				end := strings.IndexAny(s, space+">")
				if end < 0 {
					return "", nil, "", false
				}
				value, s = s[:end], s[end:]
			}
		}
		if _, twice := attrs[key]; !twice {
			attrs[key] = html.UnescapeString(value)
		}
	}
}

// lower changes only ASCII letters, as a browser does for names. So the length stays.
func lower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// afterEnd returns what follows the end tag of an element that holds only text.
func afterEnd(s, name string) (string, bool) {
	text, rest := "", s
	for {
		at := strings.Index(lower(rest), "</"+name)
		if at < 0 {
			return "", false
		}
		text, rest = text+rest[:at], rest[at+len("</"+name):]
		if rest == "" {
			return "", false
		}
		if !strings.ContainsRune(" \t\r\n\f/>", rune(rest[0])) {
			continue // the name goes on
		}
		// After "<!--", a script can hold "</script>" without coming to its end.
		if name == "script" && strings.Contains(text, "<!--") {
			return "", false
		}
		return strings.CutPrefix(strings.TrimLeft(rest, " \t\r\n\f"), ">")
	}
}

// each returns every policy that is enforced. All of them apply.
func (p policies) each() []string {
	out := slices.Clone(p.inHead)
	for _, line := range p.header.Values("Content-Security-Policy") {
		out = append(out, strings.Split(line, ",")...)
	}
	return out
}

// allowsInline reports whether the page has a policy about scripts, and still each of them lets
// inline scripts, or handlers such as onclick, run.
func (p policies) allowsInline() bool {
	limited := slices.ContainsFunc(p.each(), limitsScripts)
	for _, first := range []string{"script-src-elem", "script-src-attr"} {
		if limited && !slices.ContainsFunc(p.each(), func(policy string) bool { return stopsInline(policy, first) }) {
			return true
		}
	}
	return false
}

// stopsInline reports whether one policy stops inline scripts. The first directive that it has
// counts, and no other: first, script-src, default-src. A nonce, a hash or strict-dynamic makes a
// browser ignore unsafe-inline.
func stopsInline(policy, first string) bool {
	for _, name := range []string{first, "script-src", "default-src"} {
		d := policyDirective(policy, name)
		if d == nil {
			continue
		}
		return !slices.Contains(d[1:], "'unsafe-inline'") || slices.ContainsFunc(d[1:], func(s string) bool {
			return s == "'strict-dynamic'" || strings.HasSuffix(s, "'") && (strings.HasPrefix(s, "'nonce-") ||
				strings.HasPrefix(s, "'sha256-") || strings.HasPrefix(s, "'sha384-") || strings.HasPrefix(s, "'sha512-"))
		})
	}
	return false
}

// limitsScripts reports whether one policy says which scripts may run.
func limitsScripts(policy string) bool {
	return policyDirective(policy, "script-src") != nil || policyDirective(policy, "default-src") != nil
}

func policyDirective(policy, name string) []string {
	for d := range strings.SplitSeq(policy, ";") {
		if f := strings.Fields(strings.ToLower(d)); len(f) > 0 && f[0] == name {
			return f
		}
	}
	return nil
}

var referrerPolicies = []string{
	"no-referrer", "no-referrer-when-downgrade", "same-origin", "origin", "strict-origin",
	"origin-when-cross-origin", "strict-origin-when-cross-origin", "unsafe-url",
}

// oldReferrerPolicies are words that count only in a meta element.
var oldReferrerPolicies = map[string]string{
	"never": "no-referrer", "default": "strict-origin-when-cross-origin", "always": "unsafe-url",
	"origin-when-crossorigin": "origin-when-cross-origin",
}

// hidesAddresses reports whether the policy that applies is not unsafe-url. That of a
// meta element replaces that of the header, and the last known word of a list counts.
func (p policies) hidesAddresses() bool {
	policy := p.referrer
	if policy == "" {
		for v := range strings.SplitSeq(strings.Join(p.header.Values("Referrer-Policy"), ","), ",") {
			if v = strings.ToLower(strings.TrimSpace(v)); slices.Contains(referrerPolicies, v) {
				policy = v
			}
		}
	}
	return policy != "" && policy != "unsafe-url"
}
