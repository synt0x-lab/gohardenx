package guard

import "strings"

// LocalPath returns next if it is an address on this site, such as "/notes?page=2", and fallback if not.
// Use it for an address from the request, for example after a login:
//
//	http.Redirect(w, r, guard.LocalPath(r.FormValue("next"), "/"), http.StatusSeeOther)
//
// Next must begin with one slash. An address with a host is refused, also if it is the host of this
// site, and so is a backslash or a control character anywhere: for a browser, "/\example.com" is
// another site. Use what it returns as it is. If you parse it again, the String or the Path of the URL can
// lead to another site. LocalPath does not check whether the page exists, or whether the user may open it. It does
// not check fallback.
func LocalPath(next, fallback string) string {
	// The backslash counts everywhere, because http.Redirect makes "/\example.com" of "/./\example.com".
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.Contains(next, `\`) ||
		strings.ContainsFunc(next, func(c rune) bool { return c < ' ' || c >= 0x7f && c <= 0x9f }) {
		return fallback
	}
	return next
}
