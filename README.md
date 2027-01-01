# GoHardenX

GoHardenX attacks your Go web application from its own tests.

You write down who may use which route. GoHardenX then signs in as each of your test users,
tries what they may not do, and looks whether it worked. It runs with `go test`, needs no
other program, and its core uses only the standard library.

Package [guard](#guard-defences-for-your-application) has the usual defences for the application itself,
if you want them.

**A green run is no proof that your application is secure.** It says that these attacks did
not succeed, on the routes you listed, with the rules you wrote.

## Start

You need Go 1.26 or later and an `http.Handler`. The complete example is in
[examples/start](examples/start).

```sh
go get github.com/synt0x-lab/gohardenx@latest
```

### 1. Let GoHardenX write the first test

Put this into a test file next to your application, `once_test.go` for example, and run it once:

```go
func TestStarter(t *testing.T) { attack.WriteStarter(t, "security_test.go", newApp().mux.Routes()) }
```

It writes `security_test.go`, with a line for each of your routes. The run fails on purpose, so
that nobody forgets to remove the call. An existing file is never changed.

`newApp().mux.Routes()` belongs to the example. Pass the routes of your own application there,
because GoHardenX has to know every one. With `net/http`, replace `http.ServeMux` by `route.Mux`.
It works the same and remembers what was registered:

```go
	a.mux.HandleFunc("GET /account", a.account)
	a.mux.HandleFunc("GET /notes/{id}", a.readNote)
	a.mux.HandleFunc("POST /notes/{id}", a.editNote)
	a.mux.HandleFunc("GET /admin/users", a.listUsers)
```

For other frameworks, there are [adapters](#frameworks).

### 2. Fill it in

The new file compiles, and says in seven steps what to write. After them, it has samples in comments for what the test can
also try. Run it after each step:

```sh
go test -run TestSecurity -v .
```

It fails at least until every route has a rule, and each time it says what comes next.
GoHardenX does not suggest a rule: only you know who may use a route. [This is the finished
test](examples/start/security_test.go) of the example.

What the parts mean:

- **Target** is the server that your program starts, as in `attack.Server(newServer(h))`. GoHardenX sends its requests to
  the handler of that server, and also checks that a slow client cannot keep a connection for ever. It opens no port.
  `attack.Handler(h)` is for a handler without a server.
- **Hosts** are the names under which browsers open the application. GoHardenX also asks for other names, and expects
  that these are refused. With them, an attack from another website also notices a check that looks only at the end of a
  name. Leave `Hosts` out if your application answers for every name on purpose, for example because a proxy checks it.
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
- **Snapshot** is a file with what each user can do. The example needs it because it uses
  [`guard.WithRules`](#withrules). The report says how to create it.

For an API with tokens and JSON, two things differ:

- `Login` returns a function that sets the header:
  `r.Header.Set("Authorization", "Bearer "+token)`.
- The body is `attack.JSON(map[string]string{"text": attack.Marker})`.

### 3. Read the report

Read it to its end once, even if the test is green: it lists what was not checked. If the check
of the owner is missing, the report says:

```text
BROKEN  GHX-ACCESS-04  GET /notes/{id}: somebody gets at an object of another user [CWE-639]
  actors:   anna, ben, root
  status:   200
  evidence: the response contained the unique marker of the object
  repeat:   GET /notes/{id} as anna on a fresh note of ben (credentials omitted)
  repair:   Put the user into the query: WHERE id = ? AND owner_id = ?. Answer 404 if there is no row.
```

BROKEN means that the attack succeeded. The [other results](#three-results) are held and
INCONCLUSIVE. The first run is often not green for another reason:

| The report says | What to do |
|---|---|
| `an allowed actor was turned away` | The rule is wrong, or the route needs a body in `Requests`. A login form needs the name and password of a test user. |
| `the login of … is not alive` | `LoginCheck` does not show the text in `Sees`, or `Login` does not work. If it worked before in this run, a request may have ended the account. The report names the last route that wrote. |
| `cannot tell whether the attack changed the object` | The page in `Read` changes by itself. Choose one that shows only this object, or give its list a fixed order. |
| `an answer has no X-Content-Type-Options`, `… may be stored`, … | Set the header in the application, for all routes at once. Package [guard](#guard-defences-for-your-application) does that. |
| `guard refuses the host of the test` | Set `Spec.Hosts` to the names in `Basics.Hosts`. If `Login` sends a request itself, that needs the same host: `httptest.NewRequest("POST", "/login", body)` asks for `example.com`, so write `http://notes.example.com/login`. |
| `… is never cut off`, `an idle connection is never closed` | The server has no time limit for that. Start it with [`guard.Server`](#the-server), or set the field of `http.Server` that the report names. |
| `cannot tell success from refusal` | Give the route a text in `Shows` that only a successful answer has. |
| `1 route has no rule` | Write one. Copy the name of the route from the report. If another test covers the route, put it into `Spec.LeftOut` with the reason. The report always lists it. |
| `1 route has no rule` together with `the rule has no route` | The rule has another name than the route. Copy the line from the report. With chi, for example, `Get("/")` inside `Route("/notes/{id}")` is `GET /notes/{id}/{$}`. |

## Guard: defences for your application

Your application may have all its defences already. Then you do not need this package. If something is missing,
`guard.Server` adds the time limits, and one of these two all the rest:

| | `guard.WithoutRules` | `guard.WithRules` |
|---|---|---|
| Works with | every `http.Handler`, with any framework | `net/http`, with `route.Mux` |
| Take it if | your application already checks who may do what, or you want to keep your router | you want one list that says who may use which route |
| Security headers, and `no-store` | yes | yes |
| Refuses `POST`, `PUT`, `PATCH` and `DELETE` from other websites | yes | yes |
| Limits the size of a body | yes, to 1 MiB if you set nothing | yes, the same |
| Answers only for the names of your application | if you set `Basics.Hosts` | the same |
| Lets another site of yours send requests | if you set `Basics.TrustedOrigins` | the same |
| Checks login, role and owner | no, your application does | yes, before the handler runs |
| `Spec.Snapshot` | if you want it | needed |

Serve the handler that you get back, and give the test the same one. It can then
[take each defence out](#would-the-test-notice) and show that an attack notices it.

### The server

The servers of Go wait for ever if nobody sets a time limit. Then each client that stops in the middle of a request keeps a
connection, and it needs no login for that. `guard.Server` returns an `http.Server` with all four limits:

```go
// newServer is what the program starts and what the test attacks, so both have the same time limits.
func newServer(h http.Handler) *http.Server {
	return guard.Server(":8080", h)
}
```

The program calls `newServer(h).ListenAndServe()`, and the test has `attack.Server(newServer(h))` as its `Target`. With a
framework, this is also the way to start it, in place of `Run` of Gin or `Start` of Echo.

**Look for routes that need longer before you change to it.** They are cut off, until they have an entry in `Basics`:

| Route | Limit | Entry |
|---|---|---|
| a download that takes longer | 2 minutes | `TimeOn: map[string]time.Duration{"GET /export": 10 * time.Minute}` |
| an upload that takes longer | 1 minute | the same, with the route of the upload |
| a page that never ends, such as one that sends events | 2 minutes | `Off` with `"time"`, the route and a reason |

An entry is only for requests that all checks of `guard` have let in. Everybody else keeps the short limits. WebSockets
need no entry. You can also change the fields of the server before you start it.

### WithoutRules

The [chi sample](examples/chi/app.go) puts it around its router:

```go
// Handler is what a server and the tests use. Who may open a page is still up to the router.
func (a *App) Handler() (http.Handler, error) {
	return guard.WithoutRules(a.Router, guard.Basics{MaxBody: maxBody})
}
```

### WithRules

[examples/start](examples/start/app.go) has one list of rules. The application obeys it, and the test reads the same one:

```go
	a.rules = access.Rules{
		"GET /account":     access.SignedIn,
		"GET /notes/{id}":  access.Owner("note"),
		"POST /notes/{id}": access.Owner("note"),
		"GET /admin/users": access.Roles("admin"),
	}
```

`User` says who sent the request, and `Owns` whether the object in the address is theirs:

```go
func (a *app) handler() (http.Handler, error) {
	return guard.WithRules(&a.mux, a.config())
}

func (a *app) config() guard.Config {
	return guard.Config{
		Basics: guard.Basics{Hosts: hosts},
		Rules:  a.rules,
		Roles:  []string{"user", "admin"},
		User:   a.whoSent,
		Owns:   guard.Owns{"note": a.ownsNote},
	}
}
```

A route without a rule is an error when the program starts. If `User` or `Owns` returns an error, the request is
refused.

### What stays your task

- **Read the list of rules, line by line.** `WithRules` does what a rule says, also if the rule is wrong, and then no
  attack fails. The snapshot shows each later change. It does not show what was wrong from the start.
- **Set `Basics.Hosts` to the names of your application.** Then a page that points its own name at your server (DNS
  rebinding) gets 421, and no foreign name gets into a link that you build from `Request.Host`. For a health check
  that asks by IP address, there is `Off` with `"host"`. Add `localhost` if you also open the application there.
- **Your login must call `guard.Cookie`.** It makes a session cookie with `HttpOnly`, `Secure` and `SameSite`. `guard`
  changes no cookie by itself. Without the call, only an attack shows it, if the test names the login.
- **An address from the request, such as `next` of a login form, must go through `guard.LocalPath`.** Otherwise, a link to
  your application can lead to the website of an attacker: `http.Redirect` does not check the address.
- **A list must show only what the user may see.** `guard` looks at the address, and not at what is on the page. An attack
  looks for this too.
- **The default Content-Security-Policy is strict, and can break the pages that you have.** It blocks scripts and styles
  inside a page, `onclick`, and files from other sites. To see that before, let your application send the
  same policy as `Content-Security-Policy-Report-Only`, and open your pages. The browser blocks nothing, and its
  console says what it would block. Then change the pages, or set `Basics.CSP`. The default is
  `default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'`.
- **Safari may not store a `Secure` cookie from `http://localhost`** ([WebKit 232088](https://bugs.webkit.org/show_bug.cgi?id=232088)).
  Use HTTPS or another browser there.
- **Use Go 1.26.11, Go 1.27.4 or a later version.** In older ones, a body that is too large can crash the server if a handler
  reads it and writes the answer at the same time ([GO-2026-6859](https://pkg.go.dev/vuln/GO-2026-6859)). The limit of
  `guard` uses that part of Go.

The [documentation of the package](https://pkg.go.dev/github.com/synt0x-lab/gohardenx/guard) has the rest, such as
exceptions with a reason and other limits for single routes.

## Fields and sizes that only you know

Two attacks need a word from you. Without it, the report lists the routes where they were not
tried.

- `Extra` names a field that a request must not be able to set, such as a role or an owner.
  GoHardenX sends it and looks whether it was stored.
- `MaxBody` is the largest body that a route may take. GoHardenX sends more and counts how much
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
GoHardenX knows it is right. For the owner of a new object, use another test user as the `Value`,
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
or in `Header`, but not only in the body. GoHardenX tries the page without a code, with codes that are a little
wrong or cut off, and with the right code of another draft. Every try gets a fresh draft, so a code may work
only once. If `Read` itself needs the code, let it be a page that the owner opens without one.

`New` always returns a code, so a draft that was never shared is not tried. If its stored code is empty, an empty
code may open it: always refuse an empty stored code.

## Logins that should have ended, and the login form

These attacks run only for what you name:

```go
		s.Requests["POST /login"] = attack.Request{
			Body: attack.Form(url.Values{"name": {"anna"}, "password": {password}}),
			// Does the answer tell whether an account exists?
			AccountIn: "name", PasswordIn: "password",
		}
		s.Sessions = []attack.Session{{
			SignIn: "POST /login",
			Logout: "POST /logout",
			// The attack on Disable needs a user that no other attack uses.
			NewUser: func(name string) (attack.Actor, error) { return actor(a, name, "user"), nil },
			Disable: func(name string) error { disable(name); return nil },
		}}
```

- `SignIn` signs in with a cookie that was known before. The login must give the session a new ID.
- `Logout` and `Disable` must end a login at once. `TakeRole` takes a role away, and `EndOthers` is a route
  that ends the other logins of the user, such as a new password. `Within` allows some time, if the
  application caches logins.
- `Disable` and `TakeRole` are functions of yours. Call what an administrator uses in the application.
- `Expire` is one, too. It lets the logins of a user run out, for example with a date in the database.
- After `Logout` and after `Expire`, the old login is also sent to each route that let its user in before. Each `GET`
  gets it once before, too.
- `AccountIn` and `PasswordIn` are the names of the two fields. This attack sends up to 12 wrong passwords, and
  may lock the account.

The entries belong to the first of your `Actors`, or to the one in `Actor`. The report lists what is not set. [The
whole sample](examples/start/sessions_test.go) shows for four defences that the test notices when one is missing.

## Limits and the log

Two more fields of the `Spec` ask for attacks that need your help:

```go
Races: []attack.Race{{
	Route: "POST /events/{id}/tickets", Actors: []string{"anna", "ben"}, Most: 1,
	New: func() (attack.Params, attack.Body, error) { // an event with one seat
		return attack.Params{"id": a.newEvent(1)}, attack.Body{}, nil
	},
	Count: func(p attack.Params) (int, error) { return a.sold(p["id"]), nil },
}},
Log: a.log.read,
```

- **`Races`** sends 20 requests at the same moment, in ten rounds or more, and each round gets a new limit from `New`. If `Count`
  says more than `Most`, the limit does not hold.
  - **Count what happened, in the database,** and not the answers. An application may answer a repeated request with 200
    and do nothing.
  - Keep as many database connections open as requests come at once: `db.SetMaxIdleConns(20)`. If most requests end in an
    error, the result is INCONCLUSIVE.
  - Green does not mean that it cannot happen. The shorter the time between the check and the write, the more often it
    goes unnoticed. With `Prove`, take the lock out and see whether the test notices.
- **`Log`** returns what the application has logged since it started. At the very end, it must not have a login, a password, a CSRF
  token or the code of a link that the attacks sent. The report names the kind, and never the value.
  - A password is known only with `PasswordIn`. Secrets of fewer than 12 characters are not looked for, and the report lists them.
  - Flush a buffer first, and do not rotate the log during the test. If the log is a file, `os.ReadFile` is enough.

[The whole sample](examples/start/limits_test.go) shows that the test notices a missing lock, and a log without its filter.

## What it attacks

| Attacks | Question |
|---|---|
| `GHX-ACCESS` | Can somebody use a route or an object that is not theirs? Does an invented session cookie let somebody in? |
| `GHX-CSRF` | Can another website send a request in the name of a user? Does a GET link change something? |
| `GHX-CORS` | Do the CORS headers let another origin read or change something as the user? |
| `GHX-METHOD` | Can somebody get past a check by naming another method in a header or in a field? |
| `GHX-MASS` | Can users store a field that they must not set, such as their role? Only for fields that you name. |
| `GHX-BODY` | Does the application read more of a body than it should? Only with a limit that you set. |
| `GHX-REDIRECT` | Can an address in the request lead the user to another website? |
| `GHX-HEADER`, `GHX-CACHE` | Do the answers have the usual security headers? May pages with personal data be stored? |
| `GHX-COOKIE` | Does the session cookie have `HttpOnly`, `Secure` and `SameSite`? |
| `GHX-SESSION` | Does a login still work after the logout, after its time is over, or after the account is disabled? Does a role still work after it was taken away? Do other logins work after a change that should end them, such as a new password? Only for what you name in `Spec.Sessions`. |
| `GHX-LINK` | Does a page open without its secret code, with a wrong one, or with that of another object? Only with `access.Link`. |
| `GHX-LOGIN` | Does the login keep a session ID that somebody else may know? Does the answer tell whether an account exists? Only with `Session.SignIn` and `Request.AccountIn`. |
| `GHX-RACE` | Does a limit, such as the last ticket, hold for 20 requests at the same moment? Only for what you name in `Spec.Races`. |
| `GHX-LOG` | Is a login, a password or a secret code in the log? Only with `Spec.Log`. |
| `GHX-HOST` | Does a page for a user open under a name that is not yours? Only with `Spec.Hosts`. |
| `GHX-SLOW` | Does the server wait for ever for a client that sends slowly, does not read the answer, or does nothing? Only with `attack.Server`. |
| `GHX-RULE` | Is there a route that nobody wrote a rule for? |

[The list of all attacks](docs/attacks.md) says what each one proves, what it does not prove, how to repair what it
finds, and its CWE, OWASP Top 10 and ASVS numbers. [attacks.json](attack/attacks.json) is the same for other programs.

## What it does not attack

- SQL injection, cross-site scripting, server-side requests, path traversal, uploads.
- Passwords, rate limits, many connections at once, encryption, dependencies. Race conditions other than the limits in `Spec.Races`.
- The rest of the login. GoHardenX asks only the two questions at `GHX-LOGIN`.
- Mistakes in your rules. If a rule lets everybody in, that is what GoHardenX expects.
- Routes that are missing from the list you give it. Only with `guard.WithRules`, the test fails if one is missing.

Use other tools and reviews for these.

## Three results

| Result | Meaning |
|---|---|
| held | The attack was tried and did not succeed. |
| **BROKEN** | The attack succeeded, and there is evidence: a changed object, or a text that only a successful answer shows. |
| **INCONCLUSIVE** | GoHardenX cannot tell. For example, the login did not work, or an allowed user was turned away too. |

Only `held` is green. BROKEN and INCONCLUSIVE both fail the test. The report also lists what
was not checked, so read it once even when it is green.

## For other programs: SARIF

With the variable `GOHARDENX_SARIF`, each test also writes its findings into a file in SARIF 2.1.0, a format that many
programs read. Nothing changes in the test.

```sh
rm -rf "$PWD/sarif" && GOHARDENX_SARIF="$PWD/sarif" go test -count=1 ./...
```

- **There are two kinds of files. They must not be uploaded in the same way.** Many programs close a finding that the
  next file no longer has.
  - `….sarif` is from a test without anything INCONCLUSIVE, where each route has a rule. Upload it as a full result,
    also if it is empty: that closes what you repaired. What the report lists as not checked is not in the file either.
  - `….partial.sarif` is from a test with something INCONCLUSIVE, or with a route without a rule. A finding that is
    missing there may still be open. Upload it as a partial result, which closes nothing. With
    [TriageX](https://github.com/synt0x-lab/triagex), that is `--partial`. Do not upload it to a program that has no
    partial results. That happens easily if you upload a whole folder.
- A test that was stopped before its end, for example by a panic or a time limit, writes no file.
- Give the full path of the folder, as above: `go test` runs each package in its own folder. Begin with an empty one, because the
  file of a test that did not run stays there. `-count=1` is needed, because a result from the cache writes nothing.
- Each `Run`, `Prove` and `ProveRoutes` has a file and a tool name of its own, with the package and the test. `Prove` and
  `ProveRoutes` write only what they found in the complete application.
- The packages `app` and `app_test` can both have a test of the same name in one folder. If nothing tells which of them called
  `Run`, the file is a partial one, and the log says so.
- A finding that an exception or the baseline accepts is in the file with `suppressions`. TriageX then closes it, and opens
  it again when it is no longer accepted.
- **A route in `LeftOut` and a check in `NotChecked` are not in the file.** A program that closes what is missing also closes their
  findings, although nobody repaired them.
- If the file cannot be written, the test fails.

## For coding agents

`attack.WriteAgentRules(t, "AGENTS.md")` writes rules for coding agents into a new file: how to check a change, what a new
route needs, and that nobody makes a red test green by weakening it. Call it once from a test, like `WriteStarter`. If there is
such a file already, it stays as it is, and the test shows the part to add.

## In GitHub Actions

If a test fails there, the summary page of the run shows it too: the test with its package, and for each finding
the [lines that you know from the report](#3-read-the-report). There is nothing to set.

- A green test writes nothing. The lists of what was not checked are only in the log, with the complete report.
- If the test runs in a container that does not get the variables `GITHUB_ACTIONS` and `GITHUB_STEP_SUMMARY`,
  nothing is written.
- To switch it off, empty the variable in the command: `run: GITHUB_STEP_SUMMARY= go test ./...` (for bash). `env` in
  the workflow cannot do that, because GitHub [ignores it](https://docs.github.com/en/actions/reference/workflows-and-actions/variables)
  for its own variables.

## Would the test notice?

`attack.Prove` builds your application again without one defence, and expects an attack to
succeed. So you know that the test would notice if somebody removed it.

`attack.Without` takes one defence of package [guard](#guard-defences-for-your-application) out. For a defence of your
own, the test must be able to replace the decision. In the [chi sample](examples/chi/app.go), `mayRead` and `isAdmin` are
fields that hold a function. Middleware that is passed in works as well.

This is the whole test of the example:

```go
func TestDefences(t *testing.T) {
	attack.Prove(t, without, "headers", "cache", "host", "csrf", "body", "sign-in", "roles", "owner")
}

// without builds the application, and takes the defence out that off names.
func without(t *testing.T, off string) attack.Spec {
	a, trace := newApp(), &attack.Trace{}
	h := guarded(t, a)
	if off != "" {
		h = attack.Without(t, h, trace, off)
	}
	s := spec(a, h)
	s.Trace = trace
	return s
}
```

```text
GUARDED  owner: without it, these are broken
  GHX-ACCESS-04  GET /notes/{id}: somebody gets at an object of another user
  GHX-ACCESS-04  POST /notes/{id}: somebody gets at an object of another user
```

The time limits belong to the server and not to the handler. To take them out, give `attack.Server` an
`http.Server` that has none, as `TestTimeLimits` in the [same file](examples/start/defences_test.go) does. Only `Prove`
notices that: `ProveRoutes` tries no slow clients.

`Prove` is content if one route shows the loss, and lists the routes that showed none. Your function may call `t.Parallel`
if each application that it builds has its own data.
`attack.ProveRoutes` asks for every route that is attacked. If a route needs no proof, say why in `Unproven`. `without`
is the function that the call of `Prove` above gets:

```go
	attack.ProveRoutes(t, without,
		attack.Proof{Defence: "owner", Routes: []string{"GET /notes/{id}", "POST /notes/{id}"}, Runs: []string{"owner"}},
		attack.Proof{Defence: "roles", Routes: []string{"GET /admin/users"}, Runs: []string{"roles"}},
		attack.Proof{Defence: "sign-in", Routes: []string{"GET /account"}, Runs: []string{"sign-in"}},
	)
```

With `attack.Trace`, it also checks that an attack reached the code in place of the defence.

If the attacks do not succeed without the defence either, the result is `UNGUARDED`, and the
test fails. Then this test would not notice the loss. No attack may try what the defence
prevents, a second check may refuse the same request, or the application does not use what
you took out.

If your application has no place to take a defence out, these do it from the outside. `DropHeaders` removes
headers of the answers. `ChangeRequests` edits each request before the application gets it. `ReplaceQueries` sends
another text for a query, through `database/sql`:

```go
		case "no-store":
			s.Target = attack.Handler(attack.DropHeaders(t, h, "Cache-Control"))
		case "cross-origin":
			s.Target = attack.Handler(attack.ChangeRequests(t, h, func(r *http.Request) {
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
`attack.Loopback("http://127.0.0.1:8080")`. Other computers are refused. Over a network, GoHardenX does not see package
`guard`, so it does not know what is switched off there, and it tries no slow clients.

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

**The same authors wrote GoHardenX and both applications.** So these tests show what a finished test
can look like. They do not show how much GoHardenX finds, or that the applications are secure.

## Accept a finding for some time

```go
	return attack.Exception{
		Route: "GET /notes/{id}", ID: "GHX-ACCESS-04", Actors: []string{"root"},
		Reason: "ticket 412: support reads notes until the new tool is ready", Until: "2027-01-31",
	}
```

Put it into `Spec.Exceptions`. The report still shows the finding. The test fails again after
the date, when one more actor gets in, and when the exception is no longer needed.

**Many attacks can succeed in more than one way,** such as with one field or with another one, or by showing an
object or changing it. An exception for one of these also needs `Evidence`, the line of that name in the report.
Without it, the test fails and shows the line to copy. So nothing else on the same route is accepted unnoticed.

## Keep the permissions, and begin with an old application

Two files can stand next to the test. With `guard.WithRules`, the test needs the first one. Otherwise, both are
optional.

- `Spec.Snapshot` is a file with what each user can do. If a rule and the code become wrong
  together, the test is still green. With this file it fails, and the commit shows the change.
- `Spec.Baseline` is a file with what is broken already. The test is green with these findings and
  fails for new ones, also if a known attack now does more than before. The file can only get shorter, and is
  valid for a year at most.

A normal run never writes them. The report shows the line that does, such as:

```sh
GOHARDENX_UPDATE=snapshot go test -run '^TestSecurity$' .
```

[docs/files.md](docs/files.md) says how to use them, and what they do not protect against.

## Measured

We ran GoHardenX against [GoBreakX](https://github.com/synt0x-lab/gobreakx-vulnerable-go-web-app)
0.1.8, an application that is insecure on purpose, and its secure twin.

- GoHardenX finds **5 of the 5** cases that it was made for.
- One of the attacks that are new in v0.2 finds one more case, an API that every website may read.
- One case was only found because we named the field in the test. **We do not count it.**
- The attacks that are new in v0.3 find three more cases: a login that tells which accounts exist, a login that
  keeps a known session ID, and a draft that opens with a broken code.
  **We knew these three when we designed the attacks,** and our test names the form and the page.
- The attacks that are new in v0.9 find three more: a last seat that is sold twice, a coupon that is used too often, and
  logins in the log. **We knew these three too.** Our test creates the seat and the coupon, counts in the database, and hands
  over the log.
- The other 40 cases are out of scope (27) or traps (13). A trap is safe code that looks insecure. GoHardenX tests what one of
  these 13 is about, a check-in that looks like a race, and did not report it. The other 12 say nothing about false alarms.
- In the secure twin, nothing was broken. There is one route that GoHardenX cannot judge.

**The same authors wrote both programs, knew the cases, and used them to develop GoHardenX.** So this shows
whether GoHardenX gets worse from one version to the next. It does not show what it finds in your application.
[The full result](measure/gobreakx/README.md) also says what cannot be measured there, and why.

## Limits

- It is as good as your list of routes and your rules.
- It sends requests at the same moment only for the limits in `Spec.Races`. It does not look for other races.
- The slow clients ask only for the page in `LoginCheck`, without a login and over HTTP/1.1. The report shows the limits of
  the server, but not whether they are short enough for you.
- It does not check whether stored data turns into other data later. The
  [Fiber page](docs/frameworks.md#fiber-in-memory-or-over-the-network) shows where that can happen, and what prevents it.
- Text that is chosen by chance, or that changes every millisecond, can make a result INCONCLUSIVE.
  An example is a page that shows the exact time with fractions of a second. This can happen more often on
  Windows.
- It creates and changes objects, and it signs users out. **Use a test database, never the
  real one.** GoHardenX cannot tell which one your handler uses.
- Until version 1.0, the API can change between versions. [CHANGELOG.md](CHANGELOG.md) says how.

The [threat model](docs/threat-model.md) says what GoHardenX protects against when it runs
itself.

## Help

- A false alarm, a missed attack or a new framework: [open an issue](https://github.com/synt0x-lab/gohardenx/issues/new/choose).
- A security problem in GoHardenX: [SECURITY.md](SECURITY.md).
- Your own attack or adapter: [CONTRIBUTING.md](CONTRIBUTING.md).

Licence: [Apache 2.0](LICENSE).
