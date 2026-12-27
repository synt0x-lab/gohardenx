# gohardenx

gohardenx attacks your Go web application from its own tests.

You write down who may use which route. gohardenx then signs in as each of your test users,
tries what they may not do, and looks whether it worked. It runs with `go test`, needs no
other program, and its core uses only the standard library.

**A green run is no proof that your application is secure.** It says that these attacks did
not succeed, on the routes you listed, with the rules you wrote.

## Start

You need Go 1.26 or later and an `http.Handler`. The complete example is in
[examples/start](examples/start).

```sh
go get github.com/synt0x-lab/gohardenx@latest
```

### 1. Let gohardenx write the first test

Put this into a test file next to your application, `once_test.go` for example, and run it once:

```go
func TestStarter(t *testing.T) { attack.WriteStarter(t, "security_test.go", newApp().mux.Routes()) }
```

It writes `security_test.go`, with a line for each of your routes. The run fails on purpose, so
that nobody forgets to remove the call. An existing file is never changed.

`newApp().mux.Routes()` belongs to the example. Pass the routes of your own application there,
because gohardenx has to know every one. With `net/http`, replace `http.ServeMux` by `route.Mux`.
It works the same and remembers what was registered:

```go
	a.mux.HandleFunc("GET /account", a.signedIn(a.account))
	a.mux.HandleFunc("GET /notes/{id}", a.signedIn(a.readNote))
	a.mux.HandleFunc("POST /notes/{id}", a.signedIn(a.editNote))
	a.mux.HandleFunc("GET /admin/users", a.signedIn(a.listUsers))
```

For other frameworks, there are [adapters](#frameworks).

### 2. Fill it in

The new file compiles, and says in seven steps what to write. Run it after each one:

```sh
go test -run TestSecurity -v .
```

It fails at least until every route has a rule, and each time it says what comes next.
gohardenx does not suggest a rule: only you know who may use a route. [This is the finished
test](examples/start/security_test.go) of the example.

What the parts mean:

- **Actors** are your test users. Take two with the same role, so that one can try to get at
  the objects of the other. `Login` signs in anew each time, so let it create the session
  directly, without the password. `Sees` is a text that only this user gets on `LoginCheck`.
- **Rules** say who may use a route: `access.Public`, `SignedIn`, `Roles`, `Owner`, `Nobody`,
  or several of them with `access.AnyOf`. A route without a rule fails the test. If a route has an
  ID and is for a role, add the kind of object: `access.Roles("admin").On("account")`. If a secret
  code in the address opens an object, see [Secret links](#secret-links).
- **Objects** say how to make a fresh note for a user. `owner` is the `Name` of an actor, and
  `marker` is a random text to store in the note. If somebody else sees it, or it changes,
  the attack succeeded. `New` returns the ID under the name that the route has in braces.
  `Missing` is an ID that no note has. A file without routes that name an ID has no step for this.
- **Requests** add what a route needs, such as a body. `Shows` is a text that only a
  successful answer has.

For an API with tokens and JSON, two things differ:

- `Login` returns a function that sets the header:
  `r.Header.Set("Authorization", "Bearer "+token)`.
- The body is `attack.JSON(map[string]string{"text": attack.Marker})`.

### 3. Read the report

Read it to its end once, even if the test is green: it lists what was not checked. If the check
of the owner is missing in `readNote`, the report says:

```text
BROKEN  GHX-ACCESS-04  GET /notes/{id}: somebody gets at an object of another user [CWE-639]
  actors:   anna, ben, root
  status:   200
  evidence: the response contained the unique marker of the object
  repeat:   GET /notes/{id} as anna on a fresh note of ben (credentials omitted)
```

BROKEN means that the attack succeeded. The [other results](#three-results) are held and
INCONCLUSIVE. The first run is often not green for another reason:

| The report says | What to do |
|---|---|
| `an allowed actor was turned away` | The rule is wrong, or the route needs a body in `Requests`. A login form needs the name and password of a test user. |
| `the login of … is not alive` | `LoginCheck` does not show the text in `Sees`, or `Login` does not work. If it worked before in this run, a request may have ended the account. The report names the last route that wrote. |
| `cannot tell whether the attack changed the object` | The page in `Read` changes by itself. Choose one that shows only this object, or give its list a fixed order. |
| `an answer has no X-Content-Type-Options`, `… may be stored`, … | Set the header in the application, for all routes at once. `ServeHTTP` in [app.go](examples/start/app.go) shows how. |
| `cannot tell success from refusal` | Give the route a text in `Shows` that only a successful answer has. |
| `1 route has no rule` | Write one. Copy the name of the route from the report. If another test covers the route, put it into `Spec.LeftOut` with the reason. The report always lists it. |
| `1 route has no rule` together with `the rule has no route` | The rule has another name than the route. Copy the line from the report. With chi, for example, `Get("/")` inside `Route("/notes/{id}")` is `GET /notes/{id}/{$}`. |

## Fields and sizes that only you know

Two attacks need a word from you. Without it, the report lists the routes where they were not
tried.

- `Extra` names a field that a request must not be able to set, such as a role or an owner.
  gohardenx sends it and looks whether it was stored.
- `MaxBody` is the largest body that a route may take. gohardenx sends more and counts how much
  your application reads.

```go
	s.Requests["POST /profile"] = attack.Request{
		Body: attack.Form(url.Values{"name": {attack.Marker}}),
		// Users must not make themselves administrators.
		Extra: []attack.Extra{{Field: "role", Value: "admin", Read: "GET /profile", Shows: "Role: admin"}},
		// More than any form of this page has, in bytes.
		MaxBody: 64 << 10,
	}
```

`Read` is the page that shows the field afterwards, and `Shows` is a text that is there only if
the field was set. Someone else must see that text too, such as a real administrator, so that
gohardenx knows it is right. For the owner of a new object, use another test user as the `Value`,
and a page in `Read` where users see only their own objects. If the object is then on the page of the
other user, the report says so.

## Secret links

Some pages need no login, but a code that nobody can guess, such as `/drafts/7?code=9f2c…`. The rule
for them is `access.Link`. It names the kind of object, and the value from `New` that is the code:

```go
	s.Rules["GET /drafts/{id}"] = access.AnyOf(access.Owner("draft"), access.Link("draft", "code"))
	s.Requests["GET /drafts/{id}"] = attack.Request{Query: map[string]string{"code": "{code}"}}
```

Here, the owner needs no code. `New` of `draft` returns `code` next to `id`. The code can also be in the path
or in `Header`, but not only in the body. gohardenx tries the page without a code, with codes that are a little
wrong or cut off, and with the right code of another draft. Every try gets a fresh draft, so a code may work
only once. If `Read` itself needs the code, let it be a page that the owner opens without one.

`New` always returns a code, so a draft that was never shared is not tried. If its stored code is empty, an empty
code may open it: always refuse an empty stored code.

## What it attacks

| Attacks | Question |
|---|---|
| `GHX-ACCESS` | Can somebody use a route or an object that is not theirs? |
| `GHX-CSRF` | Can another website send a request in the name of a user? Does a GET link change something? |
| `GHX-CORS` | Do the CORS headers let another origin read or change something as the user? |
| `GHX-METHOD` | Can somebody get past a check by naming another method in a header or in a field? |
| `GHX-MASS` | Can users store a field that they must not set, such as their role? Only for fields that you name. |
| `GHX-BODY` | Does the application read more of a body than it should? Only with a limit that you set. |
| `GHX-REDIRECT` | Can an address in the request lead the user to another website? |
| `GHX-HEADER`, `GHX-CACHE` | Do the answers have the usual security headers? May pages with personal data be stored? |
| `GHX-COOKIE` | Does the session cookie have `HttpOnly`, `Secure` and `SameSite`? |
| `GHX-SESSION` | Does a login still work after the logout, or after an account is disabled? Only for what you name in `Spec.Sessions`. |
| `GHX-LINK` | Does a page open without its secret code, with a wrong one, or with that of another object? Only with `access.Link`. |
| `GHX-LOGIN` | Does the login keep a session ID that somebody else may know? Does the answer tell whether an account exists? Only with `Session.SignIn` and `Request.AccountIn`. |
| `GHX-RULE` | Is there a route that nobody wrote a rule for? |

[attacks.json](attack/attacks.json) lists every attack: what it proves, what it does not
prove, and its CWE, OWASP Top 10 and ASVS numbers.

## What it does not attack

- SQL injection, cross-site scripting, server-side requests, path traversal, uploads.
- Passwords, rate limits, the login itself, race conditions, encryption, dependencies.
- Mistakes in your rules. If a rule lets everybody in, that is what gohardenx expects.
- Routes that are missing from the list you give it.

Use other tools and reviews for these.

## Three results

| Result | Meaning |
|---|---|
| held | The attack was tried and did not succeed. |
| **BROKEN** | The attack succeeded, and there is evidence: a changed object, or a text that only a successful answer shows. |
| **INCONCLUSIVE** | gohardenx cannot tell. For example, the login did not work, or an allowed user was turned away too. |

Only `held` is green. BROKEN and INCONCLUSIVE both fail the test. The report also lists what
was not checked, so read it once even when it is green.

## Would the test notice?

`attack.Prove` builds your application again without one defence, and expects an attack to
succeed. So you know that the test would notice if somebody removed it.

For that, a test must be able to replace the decision. In the example, `ownsNote` and
`isAdmin` are fields that hold a function. Middleware that is passed in works as well.

```go
func TestDefences(t *testing.T) {
	attack.Prove(t, func(t *testing.T, off string) attack.Spec {
		a := newApp()
		switch off {
		case "":
		case "owner-check":
			a.ownsNote = func(user, note) bool { return true }
		case "admin-only":
			a.isAdmin = func(user) bool { return true }
		default:
			t.Fatalf("unknown defence %q", off)
		}
		return spec(a)
	}, "owner-check", "admin-only")
}
```

```text
GUARDED  owner-check: without it, these are broken
  GHX-ACCESS-04  GET /notes/{id}: somebody gets at an object of another user
  GHX-ACCESS-04  POST /notes/{id}: somebody gets at an object of another user
```

`Prove` is content if one route shows the loss, and lists the routes that showed none.
`attack.ProveRoutes` asks for every route that is attacked. If a route needs no proof, say why. `without`
is the function that the call of `Prove` above gets:

```go
	attack.ProveRoutes(t, without,
		attack.Proof{Defence: "owner-check", Routes: []string{"GET /notes/{id}", "POST /notes/{id}"}},
		attack.Proof{Defence: "admin-only", Routes: []string{"GET /admin/users"}},
		attack.Proof{Unproven: "only shows who is signed in", Routes: []string{"GET /account"}},
	)
```

With `attack.Trace`, it also checks that an attack reached the code in place of the defence.

If the attacks do not succeed without the defence either, the result is `UNGUARDED`, and the
test fails. Then this test would not notice the loss. No attack may try what the defence
prevents, a second check may refuse the same request, or the application does not use what
you took out.

If the application has no place to take a defence out, these do it from the outside. `DropHeaders` removes
headers of the answers. `ChangeRequests` edits each request before the application gets it. `ReplaceQueries` sends
another text for a query, through `database/sql`:

```go
		case "no-store":
			s.Target = attack.Handler(attack.DropHeaders(t, a, "Cache-Control"))
		case "cross-origin":
			s.Target = attack.Handler(attack.ChangeRequests(t, a, func(r *http.Request) {
				r.Header.Del("Sec-Fetch-Site")
				r.Header.Del("Origin")
			}))
		case "note-owner":
			db = attack.ReplaceQueries(t, db, trace, attack.Query{
				Name: "findNote", Old: findNote, New: strings.Replace(findNote, "owner = ?", "? IS NOT NULL", 1),
			})
```

`Old` must be the whole text that the application sends. If one of them finds nothing to take out, a good
defence looks `UNGUARDED` or `UNPROVEN`, and the output of the test says why. If only some of several queries
were not sent, just `Runs` in a `Proof` shows it.

Keep the code that removes a defence in a `_test.go` file. Then it is not a part of your real
program, and no setting can switch the defence off there.

## Frameworks

| Framework | Get the list of routes with |
|---|---|
| `net/http` | `route.Mux` |
| chi v5 | `adapters/chiroute` |
| Gin | `adapters/ginroute` |
| Echo v5, Echo v4 | `adapters/echoroute`, `adapters/echov4route` |
| gorilla/mux | `adapters/muxroute` |
| go-restful v3 | `adapters/restfulroute` |
| Fiber v3 | `adapters/fiberroute` |
| Huma v2 | the adapter of the router below it |

Each adapter is a module of its own, so nobody downloads a framework they do not use:

```sh
go get github.com/synt0x-lab/gohardenx/adapters/chiroute@latest
```

```go
	routes, err := chiroute.Routes(a.Router)
	if err != nil {
		t.Fatal(err)
	}
```

An adapter returns an error for a route that it cannot translate. Do not ignore it.
[docs/frameworks.md](docs/frameworks.md) has a complete sample for each framework and **the
known limits**.

An application that already runs on your own computer can be attacked with
`attack.Loopback("http://127.0.0.1:8080")`. Other computers are refused.

## Two real applications

The example in [examples/start](examples/start) is small on purpose. These two tests are for complete
applications, and each run uses a real MySQL database:

- **[TriageX](https://github.com/synt0x-lab/triagex)** collects the findings of security scanners.
  [Its test](https://github.com/synt0x-lab/triagex/blob/main/internal/httpapi/attacks_integration_test.go)
  gets the routes from chi with the adapter, and has users with different roles in two teams. It takes
  a defence out with a handler around the router, a setting of the router, or a service that it replaces.
- **[Pentmax](https://github.com/synt0x-lab/pentmax)** manages penetration tests.
  [Its test](https://github.com/synt0x-lab/pentmax/blob/main/internal/server/hardenx_integration_test.go)
  signs in with sessions, with API tokens, and with logins that still miss the second factor. It takes a
  defence out by changing the policy of a route, or an SQL query on its way to the database. With
  `attack.Trace`, it checks that an attack reached the changed query.

Both take a defence out only in test code. Parts of each test are in other files of the same folder,
such as the queries that Pentmax changes. Both attack only a part of the routes, and `Spec.LeftOut`
gives the reason for each of the others.

**The same authors wrote gohardenx and both applications.** So these tests show what a finished test
can look like. They do not show how much gohardenx finds, or that the applications are secure.

## Accept a finding for some time

```go
	return attack.Exception{
		Route: "GET /notes/{id}", Finding: "GHX-ACCESS-04", Actors: []string{"root"},
		Reason: "ticket 412: support reads notes until the new tool is ready", Until: "2027-01-31",
	}
```

Put it into `Spec.Exceptions`. The report still shows the finding. The test fails again after
the date, when one more actor gets in, and when the exception is no longer needed.

## Keep the permissions, and begin with an old application

Two files can stand next to the test. Both are optional.

- `Spec.Snapshot` is a file with what each user can do. If a rule and the code become wrong
  together, the test is still green. With this file it fails, and the commit shows the change.
- `Spec.Baseline` is a file with what is broken already. The test is green with these findings and
  fails for new ones. The file can only get shorter, and is valid for a year at most.

A normal run never writes them. The report shows the line that does, such as:

```sh
GOHARDENX_UPDATE=snapshot go test -run '^TestSecurity$' .
```

[docs/files.md](docs/files.md) says how to use them, and what they do not protect against.

## Measured

We ran gohardenx against [gobreakx](https://github.com/synt0x-lab/gobreakx-vulnerable-go-web-app)
0.1.7, an application that is insecure on purpose, and its secure twin.

- In the first measurement, gohardenx found **3 of the 5** cases that it was made for. After we
  changed it because of the two it missed, it finds **5 of 5**.
- One of the attacks that are new in v0.2 finds one more case, an API that every website may read.
- One case was only found because we named the field in the test. **We do not count it.**
- The other 46 cases are out of scope (33) or traps (13). A trap is safe code that looks insecure.
  gohardenx does not test what these 13 are about yet, so they say nothing about false alarms.
  The secure twin does: see the next line.
- In the secure twin, nothing was broken. There is one route that gohardenx cannot judge.

**The same authors wrote both programs and knew the cases.** So this shows whether gohardenx
gets worse from one version to the next. It does not show what it finds in your application.
[The full result](measure/gobreakx/README.md) says what was missed and why.

## Limits

- It is as good as your list of routes and your rules.
- An attack sends one request after another. It does not look for races.
- It cannot see data that turns into other data later. The [Fiber page](docs/frameworks.md#fiber-in-memory-or-over-the-network)
  has an example that it did not notice.
- Text that is chosen by chance, or that changes every millisecond, can make a result INCONCLUSIVE.
  An example is a page that shows the exact time with fractions of a second. This can happen more often on
  Windows.
- It creates and changes objects, and it signs users out. **Use a test database, never the
  real one.** gohardenx cannot tell which one your handler uses.
- Until version 1.0, the API can change between versions. [CHANGELOG.md](CHANGELOG.md) says how.

The [threat model](docs/threat-model.md) says what gohardenx protects against when it runs
itself.

## Help

- A false alarm, a missed attack or a new framework: [open an issue](https://github.com/synt0x-lab/gohardenx/issues/new/choose).
- A security problem in gohardenx: [SECURITY.md](SECURITY.md).
- Your own attack or adapter: [CONTRIBUTING.md](CONTRIBUTING.md).

Licence: [Apache 2.0](LICENSE).
