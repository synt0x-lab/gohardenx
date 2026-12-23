# gohardenx

gohardenx attacks your Go web application from its own tests.

You write down who may use which route. gohardenx then signs in as each of your test users,
tries what they may not do, and looks whether it worked. It runs with `go test`, needs no
other program, and its core uses only the standard library.

**A green run is no proof that your application is secure.** It says that these attacks did
not succeed, on the routes you listed, with the rules you wrote.

## What it attacks

| Attacks | Question |
|---|---|
| `GHX-ACCESS` | Can somebody use a route or an object that is not theirs? |
| `GHX-CSRF` | Can another website send a request in the name of a user? Does a GET link change something? |
| `GHX-HEADER`, `GHX-CACHE` | Do the answers have the usual security headers? May pages with personal data be stored? |
| `GHX-COOKIE` | Does the session cookie have `HttpOnly`, `Secure` and `SameSite`? |
| `GHX-RULE` | Is there a route that nobody wrote a rule for? |

[attacks.json](attack/attacks.json) lists every attack: what it proves, what it does not
prove, and its CWE, OWASP Top 10 and ASVS numbers.

## What it does not attack

- SQL injection, cross-site scripting, server-side requests, path traversal, uploads.
- Passwords, rate limits, the login itself, race conditions, encryption, dependencies.
- CORS answers. The report lists the routes where they matter.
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

## The first test

You need Go 1.26 or later and an `http.Handler`. The complete example is in
[examples/start](examples/start).

```sh
go get github.com/synt0x-lab/gohardenx@latest
```

### 1. The list of routes

gohardenx has to know every route. With `net/http`, replace `http.ServeMux` by `route.Mux`.
It works the same and remembers what was registered:

```go
	a.mux.HandleFunc("GET /account", a.signedIn(a.account))
	a.mux.HandleFunc("GET /notes/{id}", a.signedIn(a.readNote))
	a.mux.HandleFunc("POST /notes/{id}", a.signedIn(a.editNote))
	a.mux.HandleFunc("GET /admin/users", a.signedIn(a.listUsers))
```

For other frameworks, there are [adapters](#frameworks).

### 2. The test

Put this into `security_test.go`, next to your application. The names that belong to the
example are `newApp`, `a.mux`, `addUser`, `addNote` and `startSession`; use your own.

```go
func TestSecurity(t *testing.T) { attack.Run(t, spec(newApp())) }

func spec(a *app) attack.Spec {
	return attack.Spec{
		Target:     attack.Handler(a),
		Routes:     a.mux.Routes(),
		LoginCheck: "GET /account",
		Actors:     []attack.Actor{actor(a, "anna", "user"), actor(a, "ben", "user"), actor(a, "root", "admin")},
		Rules: access.Rules{
			"GET /account":     access.SignedIn,
			"GET /notes/{id}":  access.Owner("note"),
			"POST /notes/{id}": access.Owner("note"),
			"GET /admin/users": access.Roles("admin"),
		},
		Requests: map[string]attack.Request{
			"POST /notes/{id}": {Body: attack.Form(url.Values{"text": {attack.Marker}})},
			"GET /admin/users": {Shows: "ben@example.test"},
		},
		Objects: map[string]attack.Object{
			"note": {
				New: func(owner, marker string) (attack.Params, error) {
					return attack.Params{"id": strconv.Itoa(a.addNote(owner, marker))}, nil
				},
				Missing: attack.Params{"id": "999999"},
				Read:    "GET /notes/{id}",
			},
		},
	}
}

func actor(a *app, name, role string) attack.Actor {
	a.addUser(name, role)
	return attack.Actor{
		Name: name,
		Role: role,
		Sees: name + "@example.test",
		Login: func() (attack.Auth, error) {
			session := a.startSession(name)
			return func(r *http.Request) error { r.AddCookie(session); return nil }, nil
		},
	}
}
```

What the parts mean:

- **Actors** are your test users. Take two with the same role, so that one can try to get at
  the objects of the other. `Login` signs in anew each time, so let it create the session
  directly, without the password. `Sees` is a text that only this user gets on `LoginCheck`.
- **Rules** say who may use a route: `access.Public`, `SignedIn`, `Roles`, `Owner`, `Nobody`,
  or several of them with `access.AnyOf`. A route without a rule fails the test.
- **Objects** say how to make a fresh note for a user. `owner` is the `Name` of an actor, and
  `marker` is a random text to store in the note. If somebody else sees it, or it changes,
  the attack succeeded. `New` returns the ID under the name that the route has in braces.
  `Missing` is an ID that no note has.
- **Requests** add what a route needs, such as a body. `Shows` is a text that only a
  successful answer has.

For an API with tokens and JSON, two things differ:

- `Login` returns a function that sets the header:
  `r.Header.Set("Authorization", "Bearer "+token)`.
- The body is `attack.JSON(map[string]string{"text": attack.Marker})`.

### 3. Run it

```sh
go test -run TestSecurity -v .
```

If the check of the owner is missing in `readNote`, the report says:

```text
BROKEN  GHX-ACCESS-04  GET /notes/{id}: somebody gets at an object of another user [CWE-639]
  actors:   anna, ben, root
  status:   200
  evidence: the response contained the unique marker of the object
  repeat:   GET /notes/{id} as anna on a fresh note of ben (credentials omitted)
```

The first run is often not green for another reason:

| The report says | What to do |
|---|---|
| `an allowed actor was turned away` | The rule is wrong, or the route needs a body in `Requests`. A login form needs the name and password of a test user. |
| `the login of … is not alive` | `LoginCheck` does not show the text in `Sees`, or `Login` does not work. |
| `an answer has no X-Content-Type-Options`, `… may be stored`, … | Set the header in the application, for all routes at once. `ServeHTTP` in [app.go](examples/start/app.go) shows how. |
| `cannot tell success from refusal` | Give the route a text in `Shows` that only a successful answer has. |
| `1 route has no rule` | Write one. Copy the name of the route from the report. |
| `1 route has no rule` together with `the rule has no route` | The rule has another name than the route. Copy the line from the report. With chi, for example, `Get("/")` inside `Route("/notes/{id}")` is `GET /notes/{id}/{$}`. |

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

## Accept a finding for some time

```go
	return attack.Exception{
		Route: "GET /notes/{id}", Finding: "GHX-ACCESS-04", Actors: []string{"root"},
		Reason: "ticket 412: support reads notes until the new tool is ready", Until: "2027-01-31",
	}
```

Put it into `Spec.Exceptions`. The report still shows the finding. The test fails again after
the date, when one more actor gets in, and when the exception is no longer needed.

## Measured

We ran gohardenx against [gobreakx](https://github.com/synt0x-lab/gobreakx-vulnerable-go-web-app)
0.1.6, an application that is insecure on purpose, and its secure twin.

- By itself, gohardenx found **3 of the 5** cases that are in its scope.
- After we changed gohardenx because of the two it missed, it finds **5 of 5**.
- The other 48 cases are out of scope (35) or traps (13). No trap was reported.
- In the secure twin, it reported one real weakness and one route that it cannot judge.

**The same authors wrote both programs and knew the cases.** So this shows whether gohardenx
gets worse from one version to the next. It does not show what it finds in your application.
[The full result](measure/gobreakx/README.md) says what was missed and why.

## Limits

- It is as good as your list of routes and your rules.
- An attack sends one request after another. It does not look for races.
- It cannot see data that turns into other data later. The [Fiber page](docs/frameworks.md#fiber-in-memory-or-over-the-network)
  has an example that it did not notice.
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
