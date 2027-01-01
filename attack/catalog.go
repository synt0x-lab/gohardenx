package attack

import (
	"regexp"
	"slices"
	"strings"
)

// The IDs of the attacks. An ID says what the attack proves, and that never changes.
// Titles and texts may. A released ID is never removed or used for something else.
const (
	visitorGetsIn       = "GHX-ACCESS-01"
	roleMissing         = "GHX-ACCESS-02"
	ownerRole           = "GHX-ACCESS-03"
	foreignObject       = "GHX-ACCESS-04"
	mixedIDs            = "GHX-ACCESS-05"
	leakingList         = "GHX-ACCESS-06"
	foreignShows        = "GHX-ACCESS-07"
	nobodyMay           = "GHX-ACCESS-08"
	crossSiteWrite      = "GHX-CSRF-01"
	subdomainWrite      = "GHX-CSRF-02"
	getWrites           = "GHX-CSRF-03"
	noSniff             = "GHX-HEADER-01"
	framing             = "GHX-HEADER-02"
	scriptPolicy        = "GHX-HEADER-03"
	referrerPolicy      = "GHX-HEADER-04"
	storedAnswer        = "GHX-CACHE-01"
	cookieScript        = "GHX-COOKIE-01"
	cookieSameSite      = "GHX-COOKIE-02"
	cookieSecure        = "GHX-COOKIE-03"
	routeNoRule         = "GHX-RULE-01"
	methodNoRule        = "GHX-RULE-02"
	foreignRead         = "GHX-CORS-01"
	foreignWrite        = "GHX-CORS-02"
	openRedirect        = "GHX-REDIRECT-01"
	storedPublic        = "GHX-CACHE-02"
	otherMethod         = "GHX-METHOD-01"
	extraField          = "GHX-MASS-01"
	unlimitedBody       = "GHX-BODY-01"
	foreignHostAnswered = "GHX-HOST-01"
	slowHeaders         = "GHX-SLOW-01"
	slowBody            = "GHX-SLOW-02"
	slowAnswer          = "GHX-SLOW-03"
	idleClient          = "GHX-SLOW-04"
	afterLogout         = "GHX-SESSION-01"
	afterDisable        = "GHX-SESSION-02"
	afterTakeRole       = "GHX-SESSION-03"
	afterOthers         = "GHX-SESSION-04"
	afterExpire         = "GHX-SESSION-05"
	keptSession         = "GHX-LOGIN-01"
	knownAccount        = "GHX-LOGIN-02"

	withoutRightCode = "GHX-LINK-01"
	foreignCode      = "GHX-LINK-02"

	limitOverrun = "GHX-RACE-01"
	secretInLog  = "GHX-LOG-01"
)

// An entry describes one attack. attacks.json is written from these.
type entry struct {
	ID    string   `json:"id"`
	Title string   `json:"title"`
	CWE   []string `json:"cwe"`
	// OWASP names categories of the Top 10. That of the CWE comes first.
	OWASP        []string      `json:"owasp_top10"`
	ASVS         []requirement `json:"asvs"`
	Proves       string        `json:"proves"`
	DoesNotProve string        `json:"does_not_prove"`
	Repair       string        `json:"repair"`
	Skip         []string      `json:"skip"` // values of NotChecked.Check
	Since        string        `json:"since"`
	Retired      string        `json:"retired"` // the version that no longer has the attack
}

type requirement struct {
	ID string `json:"id"`
	// Covers is always "part": no attack shows that a requirement is met.
	Covers string `json:"covers"`
	Note   string `json:"note"`
}

func asvs(ids ...string) []requirement {
	out := []requirement{}
	for _, id := range ids {
		out = append(out, requirement{ID: "v5.0.0-" + id, Covers: "part"})
	}
	return out
}

func asvsNote(id, note string) []requirement {
	return []requirement{{ID: "v5.0.0-" + id, Covers: "part", Note: note}}
}

const (
	byRule        = "It does not prove that the rule itself is right, or that nobody else gets in."
	seenOnly      = "It says nothing about answers that the test did not see, or about headers that a proxy adds or removes."
	aboutVisitor  = " A visitor without a login who gets in is GHX-ACCESS-01."
	firstRelease  = "v0.1.0"
	nextRelease   = "v0.2.0"
	thirdRelease  = "v0.3.0"
	sixthRelease  = "v0.6.0"
	eighthRelease = "v0.8.0"
	ninthRelease  = "v0.9.0"
	visitorSince  = "v0.7.0" // from here on, a visitor is always visitorGetsIn
	onlyEnded     = "Only LoginCheck and the routes that let this user in before were asked, each once after the end. Before the end, only GET routes got this login, so a cache that only a write fills is not noticed. Routes with a CSRF token were not asked, and for a write without Read and without Shows, a refusal that comes too late is not noticed. "
	onlyLogin     = "Only LoginCheck was asked: another route that checks the login in its own way, such as an API, may still accept it. "
	sameSiteOnly  = "It does not prove that a browser sends the login. With SameSite=Lax or Strict, it does so only from a page of the same site, such as another subdomain, and that page must be allowed too."
)

// slowEntry describes what all slow clients have in common.
func slowEntry(id, title, proves string) entry {
	return entry{ID: id, Title: title, Since: sixthRelease, CWE: []string{"CWE-400"}, OWASP: []string{"A10:2025"}, ASVS: asvs("15.2.2"),
		Skip: []string{SlowClients}, Proves: proves,
		DoesNotProve: "It does not prove that a limit is short enough: the report shows how long it is. Only the page of LoginCheck was asked, without a login, over HTTP/1.1 and one connection for each attack. " +
			"Another route can have other limits. HTTP/2, many connections at once, and a proxy in front were not tried."}
}

var catalog = []entry{
	{ID: visitorGetsIn, Title: "a visitor without a login gets in",
		CWE: []string{"CWE-306"}, OWASP: []string{"A07:2025"}, ASVS: asvs("8.2.1"),
		Proves:       "Somebody without a login used a route that the rule keeps for people who are signed in: for all of them, for a role, or for the owner of an object. The request changed something, or the answer showed what only a successful answer shows. If the actor is \"invalid session\", the request had a session cookie with an invented value.",
		DoesNotProve: byRule + " An invented session cookie was not tried where the request needs a CSRF token. A signed cookie that was changed, and an invented token in a header, were not tried. An application that signs its cookie, or puts a checksum in it, refuses each invented value for that alone."},
	{ID: roleMissing, Title: "somebody without the required role gets in",
		CWE: []string{"CWE-862"}, OWASP: []string{"A01:2025"}, ASVS: asvs("8.2.1"),
		Proves:       "Somebody who is signed in, but without the role that the rule asks for, used the route. The request changed something, or the answer showed what only a successful answer shows.",
		DoesNotProve: byRule + aboutVisitor},
	{ID: ownerRole, Title: "an owner without the required role gets in",
		CWE: []string{"CWE-862"}, OWASP: []string{"A01:2025"}, ASVS: asvs("8.2.1"),
		Proves:       "The owner of an object used a route that also asks for a role, and the owner does not have that role.",
		DoesNotProve: byRule},
	{ID: foreignObject, Title: "somebody gets at an object of another user",
		CWE: []string{"CWE-639"}, OWASP: []string{"A01:2025"}, ASVS: asvs("8.2.2"),
		Proves:       "Somebody who is signed in read or changed a new object that belongs to another user, although the rule does not allow it.",
		DoesNotProve: "It does not prove which other objects or fields are open. Without this finding, not every ID and field is known to be safe." + aboutVisitor},
	{ID: mixedIDs, Title: "an ID of another user is accepted next to an own one",
		CWE: []string{"CWE-639"}, OWASP: []string{"A01:2025"}, ASVS: asvs("8.2.2"),
		Proves:       "A request with one ID of the user and one ID of another user reached the object of the other user. The application checks the IDs one by one, but not that they belong together.",
		DoesNotProve: "It does not prove which other combinations work."},
	{ID: leakingList, Title: "a list shows an object of another user",
		CWE: []string{"CWE-639"}, OWASP: []string{"A01:2025"}, ASVS: asvs("8.2.2"),
		Proves:       "A page without an ID in its address showed a new object of another user to somebody who may not read that object.",
		DoesNotProve: "It says nothing about other pages of the list, or about filters and search."},
	{ID: foreignShows, Title: "a foreign object can be told from a missing one",
		CWE: []string{"CWE-204"}, OWASP: []string{"A01:2025"}, ASVS: []requirement{},
		Proves:       "The answer for an object that somebody may not use always differs from the answer for an object that does not exist. So anybody can find out which IDs exist.",
		DoesNotProve: "It does not prove that the content of the object leaks. Differences in time are not measured."},
	{ID: nobodyMay, Title: "somebody gets in where nobody may",
		CWE: []string{"CWE-862"}, OWASP: []string{"A01:2025"}, ASVS: asvs("8.2.1"),
		Proves:       "The rule says that nobody may use this route, and an answer showed what only a successful answer shows.",
		DoesNotProve: "Without this finding, only one address is known to refuse. It says nothing about others that the same pattern matches."},
	{ID: crossSiteWrite, Title: "a request that is marked as coming from another site is accepted",
		CWE: []string{"CWE-352"}, OWASP: []string{"A01:2025"}, ASVS: asvs("3.5.1", "3.5.2"),
		Proves:       "The application carried out a request that a form on another website can send, although the request said that it came from there.",
		DoesNotProve: "It does not prove that a browser sends the login with it. A SameSite cookie may prevent that. PUT, PATCH and DELETE are not tried."},
	{ID: subdomainWrite, Title: "a request that is marked as coming from another subdomain is accepted",
		CWE: []string{"CWE-352"}, OWASP: []string{"A01:2025"}, ASVS: asvs("3.5.1"),
		Proves:       "The application carried out a request that said that it came from another subdomain of the same site. SameSite cookies do not stop such a request.",
		DoesNotProve: "It does not prove that an attacker controls a subdomain."},
	{ID: getWrites, Title: "a GET request changes the object",
		CWE: []string{"CWE-352"}, OWASP: []string{"A01:2025"}, ASVS: asvs("3.5.3"),
		Proves:       "Opening an address changed the object. A link or an image on any website can open that address for a user who is signed in.",
		DoesNotProve: "It says nothing about changes to other data."},
	{ID: noSniff, Title: "an answer has no X-Content-Type-Options: nosniff",
		CWE: []string{"CWE-693"}, OWASP: []string{"A06:2025", "A02:2025"}, ASVS: asvs("3.4.4"),
		Proves:       "At least one answer went out without this header, so a browser may guess the type of its content.",
		DoesNotProve: seenOnly, Skip: []string{Headers, "X-Content-Type-Options"}},
	{ID: framing, Title: "an HTML page can be shown inside another site",
		CWE: []string{"CWE-1021"}, OWASP: []string{"A06:2025", "A02:2025"},
		ASVS:         asvsNote("3.4.6", "The requirement asks for frame-ancestors. This check also accepts X-Frame-Options, which is not enough for the requirement."),
		Proves:       "At least one HTML page went out without frame-ancestors and without X-Frame-Options, so another website can show it in a frame.",
		DoesNotProve: seenOnly, Skip: []string{Headers, "X-Frame-Options"}},
	{ID: scriptPolicy, Title: "an HTML page has no Content-Security-Policy that limits scripts",
		CWE: []string{"CWE-693"}, OWASP: []string{"A06:2025", "A02:2025"},
		ASVS:         asvsNote("3.4.3", "The requirement asks for a header with certain directives. This check also accepts a meta element, and does not judge how good the policy is."),
		Proves:       "At least one HTML page went out without a policy that limits which scripts may run.",
		DoesNotProve: "A page that passes may still have a weak policy, for example with unsafe-inline. " + seenOnly, Skip: []string{Headers, "Content-Security-Policy"}},
	{ID: referrerPolicy, Title: "an HTML page has no Referrer-Policy",
		CWE: []string{"CWE-200"}, OWASP: []string{"A01:2025", "A02:2025"}, ASVS: asvs("3.4.5"),
		Proves:       "At least one HTML page went out without a policy for the Referer header, or with one that sends full addresses to other websites.",
		DoesNotProve: "It does not prove that an address holds something secret. " + seenOnly, Skip: []string{Headers, "Referrer-Policy"}},
	{ID: storedAnswer, Title: "an answer with personal data may be stored",
		CWE: []string{"CWE-525"}, OWASP: []string{"A06:2025"}, ASVS: asvs("14.3.2"),
		Proves:       "A page that shows data of a signed-in user went out without no-store, so the browser may keep it on the computer.",
		DoesNotProve: "Personal data is found only by the texts that the test knows. " + seenOnly, Skip: []string{NoStore}},
	{ID: cookieScript, Title: "the session cookie has no HttpOnly",
		CWE: []string{"CWE-1004"}, OWASP: []string{"A02:2025"}, ASVS: asvs("3.3.4"),
		Proves:       "The application set the cookie of the login without HttpOnly, so a script on the page can read it.",
		DoesNotProve: "It does not prove that an attacker can run a script. Other cookies are not checked.", Skip: []string{Cookies}},
	{ID: cookieSameSite, Title: "the session cookie has no SameSite",
		CWE: []string{"CWE-1275"}, OWASP: []string{"A01:2025"}, ASVS: asvs("3.3.2"),
		Proves:       "The application set the cookie of the login without SameSite, or with None, so a browser may send it with requests from other websites.",
		DoesNotProve: "It does not prove that such a request succeeds. Other cookies are not checked.", Skip: []string{Cookies}},
	{ID: cookieSecure, Title: "the session cookie has no Secure",
		CWE: []string{"CWE-614"}, OWASP: []string{"A02:2025"}, ASVS: asvsNote("3.3.1", "The requirement also asks for a certain beginning of the name. This check does not."),
		Proves:       "The application set the cookie of the login over HTTPS without Secure, so a browser also sends it without encryption.",
		DoesNotProve: "It does not prove that the application answers without encryption. Other cookies are not checked.", Skip: []string{Cookies}},
	{ID: routeNoRule, Title: "a route has no rule that says who may use it",
		CWE: []string{"CWE-862"}, OWASP: []string{"A01:2025"}, ASVS: asvs("8.1.1"),
		Proves:       "The application has a route that nobody wrote a rule for, so the test cannot say who should get in.",
		DoesNotProve: "It does not prove that the route is open. It was not attacked."},
	{ID: methodNoRule, Title: "no rule says who may use this method",
		CWE: []string{"CWE-862"}, OWASP: []string{"A01:2025"}, ASVS: asvs("8.1.1", "4.1.4"),
		Proves:       "A route accepts an HTTP method that no rule names.",
		DoesNotProve: "It does not prove that somebody gets in who should not. Only a user who may use the route with another method was tried."},
	{ID: foreignRead, Title: "CORS lets a foreign origin read an answer with personal data", Since: nextRelease,
		CWE: []string{"CWE-942"}, OWASP: []string{"A02:2025"}, ASVS: asvs("3.4.2"),
		Proves:       "The answer to a request of a signed-in user held personal data, named an origin that belongs to somebody else, and allowed it to read the answer.",
		DoesNotProve: sameSiteOnly + " Personal data is found only by the texts that the test knows."},
	{ID: foreignWrite, Title: "CORS lets a foreign origin send a request that takes effect", Since: nextRelease,
		CWE: []string{"CWE-942"}, OWASP: []string{"A02:2025"}, ASVS: asvs("3.4.2"),
		Proves:       "The application told a browser that an origin of somebody else may send this request with the login, and then carried it out.",
		DoesNotProve: sameSiteOnly + " No CSRF token was sent."},
	{ID: openRedirect, Title: "an address in the request leads to a foreign host", Since: nextRelease,
		CWE: []string{"CWE-601"}, OWASP: []string{"A01:2025"}, ASVS: asvs("3.7.2"),
		Proves:       "A parameter of the request held the address of a foreign host, and the answer redirects a browser there.",
		DoesNotProve: "Only usual names of parameters and those in RedirectIn were tried, in the query, in a form and at the top of a JSON object but not inside another field. If the ordinary request already has a usual one, it was only tried if the answer led to the page in it. Otherwise, the report lists it. Only the Location header counts, and not an address in the body of the answer. A public route that writes was only tried by a visitor without a login. If a write failed with the usual names, the report lists it. A script or a meta element can redirect too."},
	{ID: storedPublic, Title: "a public page with personal data may be stored", Since: nextRelease,
		CWE: []string{"CWE-525"}, OWASP: []string{"A06:2025"}, ASVS: asvs("14.3.2"),
		Proves:       "A public page showed data of a signed-in user that a visitor does not get, and went out without no-store. So the browser may keep it on the computer.",
		DoesNotProve: "Personal data is found only by the texts that the test knows. Only the first actor opened the page.", Skip: []string{NoStore}},
	{ID: otherMethod, Title: "a request that names another method gets past a check", Since: nextRelease,
		CWE: []string{"CWE-650"}, OWASP: []string{"A01:2025"}, ASVS: asvs("4.1.4"),
		Proves:       "Somebody who was refused, or a form on another website, sent the request with POST or GET and named the real method in a header or a parameter. The object changed, and it did not change without that name.",
		DoesNotProve: "Only usual names were tried: X-HTTP-Method-Override, X-HTTP-Method, X-Method-Override and _method. Writes whose effect no Read shows were not tried."},
	{ID: extraField, Title: "a request stores a field that the user must not set", Since: nextRelease,
		CWE: []string{"CWE-915"}, OWASP: []string{"A08:2025"}, ASVS: asvs("15.3.3"),
		Proves:       "After a request with the additional field in Extra, the page in its Read showed the text in Shows. Before it, and after the same request without the field, the page did not. Or the page showed to another actor what the request sent, each time with the field and never without it.",
		DoesNotProve: "Only the fields in Extra were tried, each with one value, at the top of the body, and by one user. Whether another value works was not tried. If the object goes to somebody who is not one of the actors, nobody sees it, and the result is INCONCLUSIVE."},
	{ID: unlimitedBody, Title: "the application reads more of a body than it should", Since: nextRelease,
		CWE: []string{"CWE-770"}, OWASP: []string{"A10:2025"},
		ASVS:         append(asvs("15.2.2"), asvsNote("5.2.1", "The requirement is about files. This attack counts bytes of any body.")...),
		Proves:       "The application read more of one request than Request.MaxBody allows, and would have read on.",
		DoesNotProve: "It does not prove that the application keeps what it reads in memory. Only the first actor who may use the route sent such a body. A compressed body that becomes large only when the application unpacks it was not tried. A proxy in front may have a limit of its own."},
	{ID: foreignHostAnswered, Title: "a request for a foreign host is answered", Since: sixthRelease,
		CWE: []string{"CWE-346"}, OWASP: []string{"A07:2025"}, ASVS: asvs(),
		Proves: "A page for a user was answered under a name that is not one of Spec.Hosts: the answer held the text in Sees or Shows, or the marker of an object, as it did under the right name. The report says which name that was.",
		DoesNotProve: "It does not prove that the answer did harm. That needs a link with the host in it, or a server that somebody can use without a login, for example one on the computer of the user. Only GET routes were asked, by one actor. " +
			"If a proxy in front refuses foreign hosts, or always replaces X-Forwarded-Host, nobody may get so far."},
	slowEntry(slowHeaders, "a client that sends its headers slowly is never cut off",
		"A client opened a connection, sent the beginning of a request, and nothing more. The server waited for the rest and had set no time limit."),
	slowEntry(slowBody, "a client that sends a body slowly is never cut off",
		"A client sent the headers of a request and one byte of a body of two. The server waited for the other one and had set no time limit. It does so also if the application does not read the body."),
	slowEntry(slowAnswer, "a client that does not read the answer is never cut off",
		"A client sent a request and did not read the answer. The server waited until it could send it, and had set no time limit."),
	slowEntry(idleClient, "an idle connection is never closed",
		"A client read an answer, and sent nothing more on the same connection. The server waited for the next request and had set no time limit."),
	{ID: afterLogout, Title: "a login works after the logout", Since: thirdRelease,
		CWE: []string{"CWE-613"}, OWASP: []string{"A07:2025"}, ASVS: asvs("7.4.1"),
		Proves:       "After the request in Session.Logout, the same login still opened LoginCheck as this user, or it worked on another route that let this user in before. So a copy of the cookie or of the token stays valid.",
		DoesNotProve: onlyEnded + "Refresh tokens and other logins of the same user were not tried. The login was more than one second old."},
	{ID: afterDisable, Title: "the login of a disabled account works", Since: thirdRelease,
		CWE: []string{"CWE-613"}, OWASP: []string{"A07:2025"}, ASVS: asvs("7.4.2"),
		Proves:       "After Session.Disable, a login from before still opened LoginCheck as this user.",
		DoesNotProve: onlyLogin + "It says nothing about other ways to disable or delete an account, or about a new login. The login was more than one second old."},
	{ID: afterTakeRole, Title: "a role that was taken away still works", Since: thirdRelease,
		CWE: []string{"CWE-613"}, OWASP: []string{"A07:2025", "A01:2025"}, ASVS: asvs("8.3.2"),
		Proves:       "After Session.TakeRole, a login from before still opened a page that the rule keeps for this role.",
		DoesNotProve: "Only GET routes without an object that are for this role alone were tried. It says nothing about rights to single objects, or about a role that was given. The login was more than one second old."},
	{ID: afterOthers, Title: "other logins work after a change that should end them", Since: thirdRelease,
		CWE: []string{"CWE-613"}, OWASP: []string{"A07:2025"}, ASVS: asvs("7.4.3"),
		Proves:       "After the request in Session.EndOthers, another login of the same user still opened LoginCheck.",
		DoesNotProve: onlyLogin + "It does not prove that the application must end them: the requirement asks for the possibility, and the test says that this route does it. The login was more than one second old."},
	{ID: afterExpire, Title: "a login works after its time is over", Since: ninthRelease,
		CWE: []string{"CWE-613"}, OWASP: []string{"A07:2025"}, ASVS: asvs("7.4.1"),
		Proves:       "After Session.Expire, a login from before still opened LoginCheck as this user, or it worked on another route that let this user in before.",
		DoesNotProve: onlyEnded + "It says nothing about how long a login lasts, or whether it ends when nobody uses it: Expire says that its time is over. The login was more than one second old."},
	{ID: keptSession, Title: "the login keeps a session ID that was known before", Since: thirdRelease,
		CWE: []string{"CWE-384"}, OWASP: []string{"A07:2025"},
		ASVS:         asvsNote("7.2.4", "The requirement also asks that a new login ends the current session of the user. This attack does not look at that half."),
		Proves:       "After the login in Session.SignIn, a cookie with a value from before the login opened LoginCheck as this user. So somebody who put that cookie into the browser of the user is signed in too.",
		DoesNotProve: "It does not prove that somebody else can put a cookie into the browser. It says nothing about whether the new login ends an older session of the user, about later steps of a login such as a second factor, or about a login with another provider. A login that is not in a cookie was not tried."},
	{ID: knownAccount, Title: "the answer tells whether an account exists", Since: thirdRelease,
		CWE: []string{"CWE-204"}, OWASP: []string{"A07:2025"}, ASVS: asvs("6.3.8"),
		Proves:       "The answers for the account in Request.AccountIn and for an invented one of the same form differed again and again, in the status, the redirect, the names of the cookies, the body or the page after the redirect.",
		DoesNotProve: "The time of the answers was not compared, nor were other headers, nor what the application sends by mail. Only one account was tried, and only the forms with AccountIn: a registration or a password reset may tell it too."},
	{ID: withoutRightCode, Title: "opens without the right code", Since: thirdRelease,
		CWE: []string{"CWE-863", "CWE-636"}, OWASP: []string{"A01:2025", "A10:2025"}, ASVS: asvs("8.2.2", "16.5.3"),
		Proves:       "Somebody whom only the code of a secret link lets in used the route with a wrong code, such as one that is one character short or that cannot be read. If the rule has nothing but Link, that may also be a request without a code.",
		DoesNotProve: "It does not prove that somebody can guess the code. An object without a code was not tried, as New always returns one: if its stored code is empty, an empty code may open it, so the application must always refuse an empty stored code. Whether the code expires, whether it works only once, and whether it gets into a log or a Referer header was not tried. A code in the body of a request was not tried. Nobody was tried on an object of their own."},
	{ID: foreignCode, Title: "the code of another object opens it", Since: thirdRelease,
		CWE: []string{"CWE-639"}, OWASP: []string{"A01:2025"}, ASVS: asvs("8.2.2"),
		Proves:       "Somebody used the route for one object with the code of another one, while every other wrong code was refused. So whoever has one link can open other objects.",
		DoesNotProve: "Both objects belonged to the same user, unless all objects of a user have one code: then the report says so, and the code of another user was tried. If a request names the object only by its code, this is not tried. Whether somebody can find out the names of other objects was not tried."},
	{ID: limitOverrun, Title: "a limit does not hold for requests at the same moment", Since: ninthRelease,
		CWE: []string{"CWE-362"}, OWASP: []string{"A06:2025"}, ASVS: asvs("15.4.2", "2.3.4"),
		Proves:       "20 requests came at the same moment, and more of them took effect than Race.Most allows, as Race.Count says. One request alone took effect once.",
		DoesNotProve: "It is a matter of chance whether two requests meet between the check and the write. If there is little time between them, as in memory, ten rounds may find nothing. With one processor, they find less. Several servers with one database were not tried, nor was a limit that no entry in Races names."},
	{ID: secretInLog, Title: "a secret is in the log", Since: ninthRelease,
		CWE: []string{"CWE-532"}, OWASP: []string{"A09:2025"}, ASVS: asvs("16.2.5"),
		Proves: "What Spec.Log returned after the attacks has a login, a password, a CSRF token or the code of a secret link that an attack sent, or that an answer set as a cookie. The report says which kind it was, and not the value.",
		DoesNotProve: "It does not prove that somebody else can read the log. Only what Log returns was looked at, and not other files or services. Only whole secrets of 12 characters or more were looked for, as they are, and with the escapes of JSON, Go, HTML and a URL, in Base64 and in hexadecimal. " +
			"A password that only the functions of the test know, and a token in the body of an answer, were not looked for. What is logged only in an error that no attack caused is not seen."},
}

func init() {
	for i := range catalog {
		if catalog[i].Since == "" {
			catalog[i].Since = firstRelease
		}
		if catalog[i].Skip == nil {
			catalog[i].Skip = []string{}
		}
		catalog[i].Repair = repairs[catalog[i].ID]
	}
}

// repairs says for each attack how to repair what it finds. The text is in the report, in attacks.json, in
// the files for other programs and in docs/attacks.md.
var repairs = map[string]string{
	visitorGetsIn:       "Check the login in front of every route, in one place. Refuse a session that the application does not know.",
	roleMissing:         "Check the role on the server for this route, before anything is read or written.",
	ownerRole:           "Check the role as well as the owner. Owning an object does not replace the role.",
	foreignObject:       "Put the user into the query: WHERE id = ? AND owner_id = ?. Answer 404 if there is no row.",
	mixedIDs:            "Check every ID in the request, also the second one, and that the objects belong together.",
	leakingList:         "Filter the list by owner in the query, not in the page.",
	foreignShows:        "Give the same status and text for a foreign object as for one that does not exist.",
	nobodyMay:           "Remove the route, or refuse it for everybody.",
	crossSiteWrite:      "Use http.CrossOriginProtection or guard, and SameSite on the session cookie.",
	subdomainWrite:      "Accept writes from your own origin only. SameSite does not stop a subdomain.",
	getWrites:           "Change data only with POST, PUT, PATCH or DELETE.",
	noSniff:             "Send X-Content-Type-Options: nosniff with every answer, also with errors.",
	framing:             "Send Content-Security-Policy: frame-ancestors 'none', or 'self' if you need it.",
	scriptPolicy:        "Send a Content-Security-Policy that allows scripts only from your own files or with a nonce.",
	referrerPolicy:      "Send Referrer-Policy: same-origin or no-referrer with every page.",
	storedAnswer:        "Send Cache-Control: no-store with every answer that holds personal data.",
	storedPublic:        "Send Cache-Control: no-store, or take the personal data off the public page.",
	cookieScript:        "Set HttpOnly on the session cookie. guard.Cookie does.",
	cookieSameSite:      "Set SameSite=Lax or Strict on the session cookie.",
	cookieSecure:        "Set Secure on the session cookie, and use the prefix __Host-.",
	routeNoRule:         "Write a rule for the route, or take the route out of the application.",
	methodNoRule:        "Write a rule for this method, or answer it with 405.",
	foreignRead:         "List the origins that may read, and never send back the Origin of the request unchecked.",
	foreignWrite:        "Allow methods and credentials only for origins on your list.",
	openRedirect:        "Accept only a path of your own. guard.LocalPath does.",
	otherMethod:         "Ignore headers and fields that name another method, or apply them before the checks.",
	extraField:          "Read the request into a type that has only the fields that the user may set.",
	unlimitedBody:       "Put http.MaxBytesReader in front of every handler.",
	foreignHostAnswered: "Answer only for your own host names, and build links from a configured address.",
	slowHeaders:         "Set ReadHeaderTimeout on http.Server. guard.Server does.",
	slowBody:            "Set ReadTimeout on http.Server, or a deadline for each request.",
	slowAnswer:          "Set WriteTimeout on http.Server, or a deadline for each answer.",
	idleClient:          "Set IdleTimeout on http.Server.",
	afterLogout:         "End the session on the server at the logout, and look it up on every route.",
	afterDisable:        "End all sessions of an account when it is disabled, or check the account on each request.",
	afterTakeRole:       "Read the role on each request, and do not keep it in the session or token.",
	afterOthers:         "End the other sessions when the password or second factor changes.",
	keptSession:         "Make a new session ID at each login, and throw the old one away.",
	knownAccount:        "Give the same answer, in the same time, whether the account exists or not.",
	withoutRightCode:    "Refuse when the code is missing, wrong or cannot be read. Compare it in constant time.",
	foreignCode:         "Look the object up by its code, or check that the code belongs to this object.",
	afterExpire:         "Check the end of the session on the server for every route, and not only in the cookie.",
	limitOverrun:        "Check and change in one step: a conditional UPDATE, a unique key, or a lock on the row.",
	secretInLog:         "Log the method, path and status. Leave out headers, bodies and the query, or remove secrets first.",
}

// saysHow reports whether the evidence of this attack always says how to repair it, so that the report would
// say it twice.
func saysHow(id string) bool {
	switch id {
	case crossSiteWrite, subdomainWrite, getWrites, unlimitedBody, foreignHostAnswered, withoutRightCode, foreignCode, routeNoRule, methodNoRule:
		return true
	}
	return slices.Contains([]string{"SESSION", "SLOW"}, middleOf(id))
}

func attackByID(id string) *entry {
	for i := range catalog {
		if catalog[i].ID == id {
			return &catalog[i]
		}
	}
	return nil
}

// proven returns a finding that says that an attack succeeded. There is no other way
// to make one, so none is without an ID.
func proven(id, route string) finding {
	e := attackByID(id)
	return finding{verdict: broken, id: id, route: route, title: e.Title, cwe: e.CWE[0]}
}

var (
	idShape     = regexp.MustCompile(`^GHX-[A-Z]+-[0-9]{2}$`)
	manyNoRules = regexp.MustCompile(`^[0-9]+ routes? ha(s|ve) no rule`)
)

// badFinding says what is wrong with the ID of an exception, or nothing.
func badFinding(finding string) string {
	e := attackByID(finding)
	switch {
	case e != nil && e.Retired == "":
		return ""
	case e != nil:
		return finding + " is not tried since " + e.Retired + "; remove the exception"
	case idShape.MatchString(finding):
		return "its ID does not exist: " + finding
	}
	title := finding
	if at := strings.LastIndex(title, " [CWE-"); at >= 0 {
		title = title[:at]
	}
	if manyNoRules.MatchString(title) {
		title = attackByID(routeNoRule).Title
	}
	if at := slices.IndexFunc(catalog, func(e entry) bool { return e.Title == title }); at >= 0 {
		return "its ID is a title, which may change; use " + catalog[at].ID
	}
	return "" // the title of an inconclusive finding, or it fits nothing, which is red
}
