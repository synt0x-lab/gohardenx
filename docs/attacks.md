# The attacks

<!-- Written from attack/catalog.go by: go test ./attack -run TestAttacksPage -update -->

Each attack has an ID that never changes its meaning. This page says what a finding proves, what it does not prove, and
how to repair it. [attacks.json](../attack/attacks.json) has the same for other programs. The ASVS numbers are
those of version 5.0.0.

Where there is a longer text for a report, it is from [Vulnatrix](https://github.com/synt0x-lab/vulnatrix), and free to copy.

## ACCESS

### GHX-ACCESS-01

**A visitor without a login gets in**

Somebody without a login used a route that the rule keeps for people who are signed in: for all of them, for a role, or for the owner of an object. The request changed something, or the answer showed what only a successful answer shows. If the actor is "invalid session", the request had a session cookie with an invented value.

- **Repair:** Check the login in front of every route, in one place. Refuse a session that the application does not know.
- **What it does not prove:** It does not prove that the rule itself is right, or that nobody else gets in. An invented session cookie was not tried where the request needs a CSRF token. A signed cookie that was changed, and an invented token in a header, were not tried. An application that signs its cookie, or puts a checksum in it, refuses each invented value for that alone.
- **Standards:** [CWE-306](https://cwe.mitre.org/data/definitions/306.html), OWASP Top 10 A07:2025, ASVS 8.2.1
- **Since:** v0.1.0
- **Longer text:** [VX-AUTH-10](https://github.com/synt0x-lab/vulnatrix/blob/main/findings/VX-AUTH-10.yaml)

### GHX-ACCESS-02

**Somebody without the required role gets in**

Somebody who is signed in, but without the role that the rule asks for, used the route. The request changed something, or the answer showed what only a successful answer shows.

- **Repair:** Check the role on the server for this route, before anything is read or written.
- **What it does not prove:** It does not prove that the rule itself is right, or that nobody else gets in. A visitor without a login who gets in is GHX-ACCESS-01.
- **Standards:** [CWE-862](https://cwe.mitre.org/data/definitions/862.html), OWASP Top 10 A01:2025, ASVS 8.2.1
- **Since:** v0.1.0
- **Longer text:** [VX-AUTHZ-01](https://github.com/synt0x-lab/vulnatrix/blob/main/findings/VX-AUTHZ-01.yaml)

### GHX-ACCESS-03

**An owner without the required role gets in**

The owner of an object used a route that also asks for a role, and the owner does not have that role.

- **Repair:** Check the role as well as the owner. Owning an object does not replace the role.
- **What it does not prove:** It does not prove that the rule itself is right, or that nobody else gets in.
- **Standards:** [CWE-862](https://cwe.mitre.org/data/definitions/862.html), OWASP Top 10 A01:2025, ASVS 8.2.1
- **Since:** v0.1.0
- **Longer text:** [VX-AUTHZ-01](https://github.com/synt0x-lab/vulnatrix/blob/main/findings/VX-AUTHZ-01.yaml)

### GHX-ACCESS-04

**Somebody gets at an object of another user**

Somebody who is signed in read or changed a new object that belongs to another user, although the rule does not allow it.

- **Repair:** Put the user into the query: WHERE id = ? AND owner\_id = ?. Answer 404 if there is no row.
- **What it does not prove:** It does not prove which other objects or fields are open. Without this finding, not every ID and field is known to be safe. A visitor without a login who gets in is GHX-ACCESS-01.
- **Standards:** [CWE-639](https://cwe.mitre.org/data/definitions/639.html), OWASP Top 10 A01:2025, ASVS 8.2.2
- **Since:** v0.1.0
- **Longer text:** [VX-IDOR-01](https://github.com/synt0x-lab/vulnatrix/blob/main/findings/VX-IDOR-01.yaml)

### GHX-ACCESS-05

**An ID of another user is accepted next to an own one**

A request with one ID of the user and one ID of another user reached the object of the other user. The application checks the IDs one by one, but not that they belong together.

- **Repair:** Check every ID in the request, also the second one, and that the objects belong together.
- **What it does not prove:** It does not prove which other combinations work.
- **Standards:** [CWE-639](https://cwe.mitre.org/data/definitions/639.html), OWASP Top 10 A01:2025, ASVS 8.2.2
- **Since:** v0.1.0
- **Longer text:** [VX-IDOR-01](https://github.com/synt0x-lab/vulnatrix/blob/main/findings/VX-IDOR-01.yaml)

### GHX-ACCESS-06

**A list shows an object of another user**

A page without an ID in its address showed a new object of another user to somebody who may not read that object.

- **Repair:** Filter the list by owner in the query, not in the page.
- **What it does not prove:** It says nothing about other pages of the list, or about filters and search.
- **Standards:** [CWE-639](https://cwe.mitre.org/data/definitions/639.html), OWASP Top 10 A01:2025, ASVS 8.2.2
- **Since:** v0.1.0
- **Longer text:** [VX-IDOR-01](https://github.com/synt0x-lab/vulnatrix/blob/main/findings/VX-IDOR-01.yaml)

### GHX-ACCESS-07

**A foreign object can be told from a missing one**

The answer for an object that somebody may not use always differs from the answer for an object that does not exist. So anybody can find out which IDs exist.

- **Repair:** Give the same status and text for a foreign object as for one that does not exist.
- **What it does not prove:** It does not prove that the content of the object leaks. Differences in time are not measured.
- **Standards:** [CWE-204](https://cwe.mitre.org/data/definitions/204.html), OWASP Top 10 A01:2025
- **Since:** v0.1.0

### GHX-ACCESS-08

**Somebody gets in where nobody may**

The rule says that nobody may use this route, and an answer showed what only a successful answer shows.

- **Repair:** Remove the route, or refuse it for everybody.
- **What it does not prove:** Without this finding, only one address is known to refuse. It says nothing about others that the same pattern matches.
- **Standards:** [CWE-862](https://cwe.mitre.org/data/definitions/862.html), OWASP Top 10 A01:2025, ASVS 8.2.1
- **Since:** v0.1.0
- **Longer text:** [VX-AUTHZ-01](https://github.com/synt0x-lab/vulnatrix/blob/main/findings/VX-AUTHZ-01.yaml)

## BODY

### GHX-BODY-01

**The application reads more of a body than it should**

The application read more of one request than Request.MaxBody allows, and would have read on.

- **Repair:** Put http.MaxBytesReader in front of every handler.
- **What it does not prove:** It does not prove that the application keeps what it reads in memory. Only the first actor who may use the route sent such a body. A compressed body that becomes large only when the application unpacks it was not tried. A proxy in front may have a limit of its own.
- **Standards:** [CWE-770](https://cwe.mitre.org/data/definitions/770.html), OWASP Top 10 A10:2025, ASVS 15.2.2, 5.2.1
- **Since:** v0.2.0
- **Longer text:** [VX-EXC-02](https://github.com/synt0x-lab/vulnatrix/blob/main/findings/VX-EXC-02.yaml)

## CACHE

### GHX-CACHE-01

**An answer with personal data may be stored**

A page that shows data of a signed-in user went out without no-store, so the browser may keep it on the computer.

- **Repair:** Send Cache-Control: no-store with every answer that holds personal data.
- **What it does not prove:** Personal data is found only by the texts that the test knows. It says nothing about answers that the test did not see, or about headers that a proxy adds or removes.
- **Standards:** [CWE-525](https://cwe.mitre.org/data/definitions/525.html), OWASP Top 10 A06:2025, ASVS 14.3.2
- **Since:** v0.1.0
- **Longer text:** [VX-INFO-05](https://github.com/synt0x-lab/vulnatrix/blob/main/findings/VX-INFO-05.yaml)

### GHX-CACHE-02

**A public page with personal data may be stored**

A public page showed data of a signed-in user that a visitor does not get, and went out without no-store. So the browser may keep it on the computer.

- **Repair:** Send Cache-Control: no-store, or take the personal data off the public page.
- **What it does not prove:** Personal data is found only by the texts that the test knows. Only the first actor opened the page.
- **Standards:** [CWE-525](https://cwe.mitre.org/data/definitions/525.html), OWASP Top 10 A06:2025, ASVS 14.3.2
- **Since:** v0.2.0
- **Longer text:** [VX-INFO-05](https://github.com/synt0x-lab/vulnatrix/blob/main/findings/VX-INFO-05.yaml)

## COOKIE

### GHX-COOKIE-01

**The session cookie has no HttpOnly**

The application set the cookie of the login without HttpOnly, so a script on the page can read it.

- **Repair:** Set HttpOnly on the session cookie. guard.Cookie does.
- **What it does not prove:** It does not prove that an attacker can run a script. Other cookies are not checked.
- **Standards:** [CWE-1004](https://cwe.mitre.org/data/definitions/1004.html), OWASP Top 10 A02:2025, ASVS 3.3.4
- **Since:** v0.1.0
- **Longer text:** [VX-MISC-02](https://github.com/synt0x-lab/vulnatrix/blob/main/findings/VX-MISC-02.yaml)

### GHX-COOKIE-02

**The session cookie has no SameSite**

The application set the cookie of the login without SameSite, or with None, so a browser may send it with requests from other websites.

- **Repair:** Set SameSite=Lax or Strict on the session cookie.
- **What it does not prove:** It does not prove that such a request succeeds. Other cookies are not checked.
- **Standards:** [CWE-1275](https://cwe.mitre.org/data/definitions/1275.html), OWASP Top 10 A01:2025, ASVS 3.3.2
- **Since:** v0.1.0
- **Longer text:** [VX-MISC-02](https://github.com/synt0x-lab/vulnatrix/blob/main/findings/VX-MISC-02.yaml)

### GHX-COOKIE-03

**The session cookie has no Secure**

The application set the cookie of the login over HTTPS without Secure, so a browser also sends it without encryption.

- **Repair:** Set Secure on the session cookie, and use the prefix \_\_Host-.
- **What it does not prove:** It does not prove that the application answers without encryption. Other cookies are not checked.
- **Standards:** [CWE-614](https://cwe.mitre.org/data/definitions/614.html), OWASP Top 10 A02:2025, ASVS 3.3.1
- **Since:** v0.1.0
- **Longer text:** [VX-MISC-02](https://github.com/synt0x-lab/vulnatrix/blob/main/findings/VX-MISC-02.yaml)

## CORS

### GHX-CORS-01

**CORS lets a foreign origin read an answer with personal data**

The answer to a request of a signed-in user held personal data, named an origin that belongs to somebody else, and allowed it to read the answer.

- **Repair:** List the origins that may read, and never send back the Origin of the request unchecked.
- **What it does not prove:** It does not prove that a browser sends the login. With SameSite=Lax or Strict, it does so only from a page of the same site, such as another subdomain, and that page must be allowed too. Personal data is found only by the texts that the test knows.
- **Standards:** [CWE-942](https://cwe.mitre.org/data/definitions/942.html), OWASP Top 10 A02:2025, ASVS 3.4.2
- **Since:** v0.2.0
- **Longer text:** [VX-CORS-01](https://github.com/synt0x-lab/vulnatrix/blob/main/findings/VX-CORS-01.yaml)

### GHX-CORS-02

**CORS lets a foreign origin send a request that takes effect**

The application told a browser that an origin of somebody else may send this request with the login, and then carried it out.

- **Repair:** Allow methods and credentials only for origins on your list.
- **What it does not prove:** It does not prove that a browser sends the login. With SameSite=Lax or Strict, it does so only from a page of the same site, such as another subdomain, and that page must be allowed too. No CSRF token was sent.
- **Standards:** [CWE-942](https://cwe.mitre.org/data/definitions/942.html), OWASP Top 10 A02:2025, ASVS 3.4.2
- **Since:** v0.2.0
- **Longer text:** [VX-CORS-01](https://github.com/synt0x-lab/vulnatrix/blob/main/findings/VX-CORS-01.yaml)

## CSRF

### GHX-CSRF-01

**A request that is marked as coming from another site is accepted**

The application carried out a request that a form on another website can send, although the request said that it came from there.

- **Repair:** Use http.CrossOriginProtection or guard, and SameSite on the session cookie.
- **What it does not prove:** It does not prove that a browser sends the login with it. A SameSite cookie may prevent that. PUT, PATCH and DELETE are not tried.
- **Standards:** [CWE-352](https://cwe.mitre.org/data/definitions/352.html), OWASP Top 10 A01:2025, ASVS 3.5.1, 3.5.2
- **Since:** v0.1.0
- **Longer text:** [VX-CSRF-01](https://github.com/synt0x-lab/vulnatrix/blob/main/findings/VX-CSRF-01.yaml)

### GHX-CSRF-02

**A request that is marked as coming from another subdomain is accepted**

The application carried out a request that said that it came from another subdomain of the same site. SameSite cookies do not stop such a request.

- **Repair:** Accept writes from your own origin only. SameSite does not stop a subdomain.
- **What it does not prove:** It does not prove that an attacker controls a subdomain.
- **Standards:** [CWE-352](https://cwe.mitre.org/data/definitions/352.html), OWASP Top 10 A01:2025, ASVS 3.5.1
- **Since:** v0.1.0
- **Longer text:** [VX-CSRF-01](https://github.com/synt0x-lab/vulnatrix/blob/main/findings/VX-CSRF-01.yaml)

### GHX-CSRF-03

**A GET request changes the object**

Opening an address changed the object. A link or an image on any website can open that address for a user who is signed in.

- **Repair:** Change data only with POST, PUT, PATCH or DELETE.
- **What it does not prove:** It says nothing about changes to other data.
- **Standards:** [CWE-352](https://cwe.mitre.org/data/definitions/352.html), OWASP Top 10 A01:2025, ASVS 3.5.3
- **Since:** v0.1.0
- **Longer text:** [VX-CSRF-01](https://github.com/synt0x-lab/vulnatrix/blob/main/findings/VX-CSRF-01.yaml)

## HEADER

### GHX-HEADER-01

**An answer has no X-Content-Type-Options: nosniff**

At least one answer went out without this header, so a browser may guess the type of its content.

- **Repair:** Send X-Content-Type-Options: nosniff with every answer, also with errors.
- **What it does not prove:** It says nothing about answers that the test did not see, or about headers that a proxy adds or removes.
- **Standards:** [CWE-693](https://cwe.mitre.org/data/definitions/693.html), OWASP Top 10 A06:2025, A02:2025, ASVS 3.4.4
- **Since:** v0.1.0
- **Longer text:** [VX-MISC-03](https://github.com/synt0x-lab/vulnatrix/blob/main/findings/VX-MISC-03.yaml)

### GHX-HEADER-02

**An HTML page can be shown inside another site**

At least one HTML page went out without frame-ancestors and without X-Frame-Options, so another website can show it in a frame.

- **Repair:** Send Content-Security-Policy: frame-ancestors 'none', or 'self' if you need it.
- **What it does not prove:** It says nothing about answers that the test did not see, or about headers that a proxy adds or removes.
- **Standards:** [CWE-1021](https://cwe.mitre.org/data/definitions/1021.html), OWASP Top 10 A06:2025, A02:2025, ASVS 3.4.6
- **Since:** v0.1.0
- **Longer text:** [VX-MISC-04](https://github.com/synt0x-lab/vulnatrix/blob/main/findings/VX-MISC-04.yaml)

### GHX-HEADER-03

**An HTML page has no Content-Security-Policy that limits scripts**

At least one HTML page went out without a policy that limits which scripts may run.

- **Repair:** Send a Content-Security-Policy that allows scripts only from your own files or with a nonce.
- **What it does not prove:** A page that passes may still have a weak policy, for example with unsafe-inline. It says nothing about answers that the test did not see, or about headers that a proxy adds or removes.
- **Standards:** [CWE-693](https://cwe.mitre.org/data/definitions/693.html), OWASP Top 10 A06:2025, A02:2025, ASVS 3.4.3
- **Since:** v0.1.0
- **Longer text:** [VX-MISC-03](https://github.com/synt0x-lab/vulnatrix/blob/main/findings/VX-MISC-03.yaml)

### GHX-HEADER-04

**An HTML page has no Referrer-Policy**

At least one HTML page went out without a policy for the Referer header, or with one that sends full addresses to other websites.

- **Repair:** Send Referrer-Policy: same-origin or no-referrer with every page.
- **What it does not prove:** It does not prove that an address holds something secret. It says nothing about answers that the test did not see, or about headers that a proxy adds or removes.
- **Standards:** [CWE-200](https://cwe.mitre.org/data/definitions/200.html), OWASP Top 10 A01:2025, A02:2025, ASVS 3.4.5
- **Since:** v0.1.0
- **Longer text:** [VX-MISC-03](https://github.com/synt0x-lab/vulnatrix/blob/main/findings/VX-MISC-03.yaml)

## HOST

### GHX-HOST-01

**A request for a foreign host is answered**

A page for a user was answered under a name that is not one of Spec.Hosts: the answer held the text in Sees or Shows, or the marker of an object, as it did under the right name. The report says which name that was.

- **Repair:** Answer only for your own host names, and build links from a configured address.
- **What it does not prove:** It does not prove that the answer did harm. That needs a link with the host in it, or a server that somebody can use without a login, for example one on the computer of the user. Only GET routes were asked, by one actor. If a proxy in front refuses foreign hosts, or always replaces X-Forwarded-Host, nobody may get so far.
- **Standards:** [CWE-346](https://cwe.mitre.org/data/definitions/346.html), OWASP Top 10 A07:2025
- **Since:** v0.6.0

## LINK

### GHX-LINK-01

**Opens without the right code**

Somebody whom only the code of a secret link lets in used the route with a wrong code, such as one that is one character short or that cannot be read. If the rule has nothing but Link, that may also be a request without a code.

- **Repair:** Refuse when the code is missing, wrong or cannot be read. Compare it in constant time.
- **What it does not prove:** It does not prove that somebody can guess the code. An object without a code was not tried, as New always returns one: if its stored code is empty, an empty code may open it, so the application must always refuse an empty stored code. Whether the code expires, whether it works only once, and whether it gets into a log or a Referer header was not tried. A code in the body of a request was not tried. Nobody was tried on an object of their own.
- **Standards:** [CWE-863](https://cwe.mitre.org/data/definitions/863.html), [CWE-636](https://cwe.mitre.org/data/definitions/636.html), OWASP Top 10 A01:2025, A10:2025, ASVS 8.2.2, 16.5.3
- **Since:** v0.3.0

### GHX-LINK-02

**The code of another object opens it**

Somebody used the route for one object with the code of another one, while every other wrong code was refused. So whoever has one link can open other objects.

- **Repair:** Look the object up by its code, or check that the code belongs to this object.
- **What it does not prove:** Both objects belonged to the same user, unless all objects of a user have one code: then the report says so, and the code of another user was tried. If a request names the object only by its code, this is not tried. Whether somebody can find out the names of other objects was not tried.
- **Standards:** [CWE-639](https://cwe.mitre.org/data/definitions/639.html), OWASP Top 10 A01:2025, ASVS 8.2.2
- **Since:** v0.3.0

## LOG

### GHX-LOG-01

**A secret is in the log**

What Spec.Log returned after the attacks has a login, a password, a CSRF token or the code of a secret link that an attack sent, or that an answer set as a cookie. The report says which kind it was, and not the value.

- **Repair:** Log the method, path and status. Leave out headers, bodies and the query, or remove secrets first.
- **What it does not prove:** It does not prove that somebody else can read the log. Only what Log returns was looked at, and not other files or services. Only whole secrets of 12 characters or more were looked for, as they are, and with the escapes of JSON, Go, HTML and a URL, in Base64 and in hexadecimal. A password that only the functions of the test know, and a token in the body of an answer, were not looked for. What is logged only in an error that no attack caused is not seen.
- **Standards:** [CWE-532](https://cwe.mitre.org/data/definitions/532.html), OWASP Top 10 A09:2025, ASVS 16.2.5
- **Since:** v0.9.0

## LOGIN

### GHX-LOGIN-01

**The login keeps a session ID that was known before**

After the login in Session.SignIn, a cookie with a value from before the login opened LoginCheck as this user. So somebody who put that cookie into the browser of the user is signed in too.

- **Repair:** Make a new session ID at each login, and throw the old one away.
- **What it does not prove:** It does not prove that somebody else can put a cookie into the browser. It says nothing about whether the new login ends an older session of the user, about later steps of a login such as a second factor, or about a login with another provider. A login that is not in a cookie was not tried.
- **Standards:** [CWE-384](https://cwe.mitre.org/data/definitions/384.html), OWASP Top 10 A07:2025, ASVS 7.2.4
- **Since:** v0.3.0
- **Longer text:** [VX-AUTH-02](https://github.com/synt0x-lab/vulnatrix/blob/main/findings/VX-AUTH-02.yaml)

### GHX-LOGIN-02

**The answer tells whether an account exists**

The answers for the account in Request.AccountIn and for an invented one of the same form differed again and again, in the status, the redirect, the names of the cookies, the body or the page after the redirect.

- **Repair:** Give the same answer, in the same time, whether the account exists or not.
- **What it does not prove:** The time of the answers was not compared, nor were other headers, nor what the application sends by mail. Only one account was tried, and only the forms with AccountIn: a registration or a password reset may tell it too.
- **Standards:** [CWE-204](https://cwe.mitre.org/data/definitions/204.html), OWASP Top 10 A07:2025, ASVS 6.3.8
- **Since:** v0.3.0
- **Longer text:** [VX-AUTH-01](https://github.com/synt0x-lab/vulnatrix/blob/main/findings/VX-AUTH-01.yaml)

## MASS

### GHX-MASS-01

**A request stores a field that the user must not set**

After a request with the additional field in Extra, the page in its Read showed the text in Shows. Before it, and after the same request without the field, the page did not. Or the page showed to another actor what the request sent, each time with the field and never without it.

- **Repair:** Read the request into a type that has only the fields that the user may set.
- **What it does not prove:** Only the fields in Extra were tried, each with one value, at the top of the body, and by one user. Whether another value works was not tried. If the object goes to somebody who is not one of the actors, nobody sees it, and the result is INCONCLUSIVE.
- **Standards:** [CWE-915](https://cwe.mitre.org/data/definitions/915.html), OWASP Top 10 A08:2025, ASVS 15.3.3
- **Since:** v0.2.0
- **Longer text:** [VX-MASS-01](https://github.com/synt0x-lab/vulnatrix/blob/main/findings/VX-MASS-01.yaml)

## METHOD

### GHX-METHOD-01

**A request that names another method gets past a check**

Somebody who was refused, or a form on another website, sent the request with POST or GET and named the real method in a header or a parameter. The object changed, and it did not change without that name.

- **Repair:** Ignore headers and fields that name another method, or apply them before the checks.
- **What it does not prove:** Only usual names were tried: X-HTTP-Method-Override, X-HTTP-Method, X-Method-Override and \_method. Writes whose effect no Read shows were not tried.
- **Standards:** [CWE-650](https://cwe.mitre.org/data/definitions/650.html), OWASP Top 10 A01:2025, ASVS 4.1.4
- **Since:** v0.2.0

## RACE

### GHX-RACE-01

**A limit does not hold for requests at the same moment**

20 requests came at the same moment, and more of them took effect than Race.Most allows, as Race.Count says. One request alone took effect once.

- **Repair:** Check and change in one step: a conditional UPDATE, a unique key, or a lock on the row.
- **What it does not prove:** It is a matter of chance whether two requests meet between the check and the write. If there is little time between them, as in memory, ten rounds may find nothing. With one processor, they find less. Several servers with one database were not tried, nor was a limit that no entry in Races names.
- **Standards:** [CWE-362](https://cwe.mitre.org/data/definitions/362.html), OWASP Top 10 A06:2025, ASVS 15.4.2, 2.3.4
- **Since:** v0.9.0
- **Longer text:** [VX-RACE-01](https://github.com/synt0x-lab/vulnatrix/blob/main/findings/VX-RACE-01.yaml)

## REDIRECT

### GHX-REDIRECT-01

**An address in the request leads to a foreign host**

A parameter of the request held the address of a foreign host, and the answer redirects a browser there.

- **Repair:** Accept only a path of your own. guard.LocalPath does.
- **What it does not prove:** Only usual names of parameters and those in RedirectIn were tried, in the query, in a form and at the top of a JSON object but not inside another field. If the ordinary request already has a usual one, it was only tried if the answer led to the page in it. Otherwise, the report lists it. Only the Location header counts, and not an address in the body of the answer. A public route that writes was only tried by a visitor without a login. If a write failed with the usual names, the report lists it. A script or a meta element can redirect too.
- **Standards:** [CWE-601](https://cwe.mitre.org/data/definitions/601.html), OWASP Top 10 A01:2025, ASVS 3.7.2
- **Since:** v0.2.0
- **Longer text:** [VX-REDIR-01](https://github.com/synt0x-lab/vulnatrix/blob/main/findings/VX-REDIR-01.yaml)

## RULE

### GHX-RULE-01

**A route has no rule that says who may use it**

The application has a route that nobody wrote a rule for, so the test cannot say who should get in.

- **Repair:** Write a rule for the route, or take the route out of the application.
- **What it does not prove:** It does not prove that the route is open. It was not attacked.
- **Standards:** [CWE-862](https://cwe.mitre.org/data/definitions/862.html), OWASP Top 10 A01:2025, ASVS 8.1.1
- **Since:** v0.1.0

### GHX-RULE-02

**No rule says who may use this method**

A route accepts an HTTP method that no rule names.

- **Repair:** Write a rule for this method, or answer it with 405.
- **What it does not prove:** It does not prove that somebody gets in who should not. Only a user who may use the route with another method was tried.
- **Standards:** [CWE-862](https://cwe.mitre.org/data/definitions/862.html), OWASP Top 10 A01:2025, ASVS 8.1.1, 4.1.4
- **Since:** v0.1.0

## SESSION

### GHX-SESSION-01

**A login works after the logout**

After the request in Session.Logout, the same login still opened LoginCheck as this user, or it worked on another route that let this user in before. So a copy of the cookie or of the token stays valid.

- **Repair:** End the session on the server at the logout, and look it up on every route.
- **What it does not prove:** Only LoginCheck and the routes that let this user in before were asked, each once after the end. Before the end, only GET routes got this login, so a cache that only a write fills is not noticed. Routes with a CSRF token were not asked, and for a write without Read and without Shows, a refusal that comes too late is not noticed. Refresh tokens and other logins of the same user were not tried. The login was more than one second old.
- **Standards:** [CWE-613](https://cwe.mitre.org/data/definitions/613.html), OWASP Top 10 A07:2025, ASVS 7.4.1
- **Since:** v0.3.0

### GHX-SESSION-02

**The login of a disabled account works**

After Session.Disable, a login from before still opened LoginCheck as this user.

- **Repair:** End all sessions of an account when it is disabled, or check the account on each request.
- **What it does not prove:** Only LoginCheck was asked: another route that checks the login in its own way, such as an API, may still accept it. It says nothing about other ways to disable or delete an account, or about a new login. The login was more than one second old.
- **Standards:** [CWE-613](https://cwe.mitre.org/data/definitions/613.html), OWASP Top 10 A07:2025, ASVS 7.4.2
- **Since:** v0.3.0

### GHX-SESSION-03

**A role that was taken away still works**

After Session.TakeRole, a login from before still opened a page that the rule keeps for this role.

- **Repair:** Read the role on each request, and do not keep it in the session or token.
- **What it does not prove:** Only GET routes without an object that are for this role alone were tried. It says nothing about rights to single objects, or about a role that was given. The login was more than one second old.
- **Standards:** [CWE-613](https://cwe.mitre.org/data/definitions/613.html), OWASP Top 10 A07:2025, A01:2025, ASVS 8.3.2
- **Since:** v0.3.0

### GHX-SESSION-04

**Other logins work after a change that should end them**

After the request in Session.EndOthers, another login of the same user still opened LoginCheck.

- **Repair:** End the other sessions when the password or second factor changes.
- **What it does not prove:** Only LoginCheck was asked: another route that checks the login in its own way, such as an API, may still accept it. It does not prove that the application must end them: the requirement asks for the possibility, and the test says that this route does it. The login was more than one second old.
- **Standards:** [CWE-613](https://cwe.mitre.org/data/definitions/613.html), OWASP Top 10 A07:2025, ASVS 7.4.3
- **Since:** v0.3.0

### GHX-SESSION-05

**A login works after its time is over**

After Session.Expire, a login from before still opened LoginCheck as this user, or it worked on another route that let this user in before.

- **Repair:** Check the end of the session on the server for every route, and not only in the cookie.
- **What it does not prove:** Only LoginCheck and the routes that let this user in before were asked, each once after the end. Before the end, only GET routes got this login, so a cache that only a write fills is not noticed. Routes with a CSRF token were not asked, and for a write without Read and without Shows, a refusal that comes too late is not noticed. It says nothing about how long a login lasts, or whether it ends when nobody uses it: Expire says that its time is over. The login was more than one second old.
- **Standards:** [CWE-613](https://cwe.mitre.org/data/definitions/613.html), OWASP Top 10 A07:2025, ASVS 7.4.1
- **Since:** v0.9.0

## SLOW

### GHX-SLOW-01

**A client that sends its headers slowly is never cut off**

A client opened a connection, sent the beginning of a request, and nothing more. The server waited for the rest and had set no time limit.

- **Repair:** Set ReadHeaderTimeout on http.Server. guard.Server does.
- **What it does not prove:** It does not prove that a limit is short enough: the report shows how long it is. Only the page of LoginCheck was asked, without a login, over HTTP/1.1 and one connection for each attack. Another route can have other limits. HTTP/2, many connections at once, and a proxy in front were not tried.
- **Standards:** [CWE-400](https://cwe.mitre.org/data/definitions/400.html), OWASP Top 10 A10:2025, ASVS 15.2.2
- **Since:** v0.6.0

### GHX-SLOW-02

**A client that sends a body slowly is never cut off**

A client sent the headers of a request and one byte of a body of two. The server waited for the other one and had set no time limit. It does so also if the application does not read the body.

- **Repair:** Set ReadTimeout on http.Server, or a deadline for each request.
- **What it does not prove:** It does not prove that a limit is short enough: the report shows how long it is. Only the page of LoginCheck was asked, without a login, over HTTP/1.1 and one connection for each attack. Another route can have other limits. HTTP/2, many connections at once, and a proxy in front were not tried.
- **Standards:** [CWE-400](https://cwe.mitre.org/data/definitions/400.html), OWASP Top 10 A10:2025, ASVS 15.2.2
- **Since:** v0.6.0

### GHX-SLOW-03

**A client that does not read the answer is never cut off**

A client sent a request and did not read the answer. The server waited until it could send it, and had set no time limit.

- **Repair:** Set WriteTimeout on http.Server, or a deadline for each answer.
- **What it does not prove:** It does not prove that a limit is short enough: the report shows how long it is. Only the page of LoginCheck was asked, without a login, over HTTP/1.1 and one connection for each attack. Another route can have other limits. HTTP/2, many connections at once, and a proxy in front were not tried.
- **Standards:** [CWE-400](https://cwe.mitre.org/data/definitions/400.html), OWASP Top 10 A10:2025, ASVS 15.2.2
- **Since:** v0.6.0

### GHX-SLOW-04

**An idle connection is never closed**

A client read an answer, and sent nothing more on the same connection. The server waited for the next request and had set no time limit.

- **Repair:** Set IdleTimeout on http.Server.
- **What it does not prove:** It does not prove that a limit is short enough: the report shows how long it is. Only the page of LoginCheck was asked, without a login, over HTTP/1.1 and one connection for each attack. Another route can have other limits. HTTP/2, many connections at once, and a proxy in front were not tried.
- **Standards:** [CWE-400](https://cwe.mitre.org/data/definitions/400.html), OWASP Top 10 A10:2025, ASVS 15.2.2
- **Since:** v0.6.0
