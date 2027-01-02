# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). Before 1.0.0, a new minor version may change the
API. Then this file says what to change. The ID of an attack never gets another meaning.

Each adapter has a version of its own. Its changes are listed here too, under its name.

## [Unreleased]

## [0.9.1] - 2027-01-02

This is only about tests that use `Actor.Groups`. For all others, the requests, the report and the snapshot stay the same.

**A test that was green can become red,** because more is attacked: see below. A snapshot needs one update.

### Fixed

- **If users and groups can own the same kind of object, both are now attacked.** Until now, an actor was tried on an object of
  another user or of another group, whichever came first in `Owners`. So a test could be green although everybody got at the
  objects of all groups. The order of `Owners` no longer matters. This is also true for:
  - a visitor without a login, and an invented session cookie,
  - a wrong code of a link,
  - somebody whom a rule with only a role keeps out. Another user in the same group is tried there too,
  - a login that is over, and a `GET` that changes something: on an own object and on one of the group,
  - a request that names objects of two kinds, such as `/boards/{board}/notes/{id}`: each of them is tried with what
    another group or another user in the same group has, next to an own one.
- If everybody whom the rule keeps out is in the same group, the result is now INCONCLUSIVE, because nobody tries what belongs to
  that group. Add an actor who is not in it.
- In a request with objects of two kinds, two wrong results are gone. An object of the actor's own group is no longer taken for a
  foreign one, which was a false `GHX-ACCESS-05`. And the second object now belongs to the actor if it can, and not to somebody
  else in the group, which was INCONCLUSIVE.

### Changed

- **The snapshot has a new word, `of another group`.** Until now, such an object was `of another user` there. Update it with
  `GOHARDENX_UPDATE=snapshot`, and read the new lines: they say what an actor gets on an object of another group.

## [0.9.0] - 2027-01-01

**After this update, a test that uses one of three old names does not compile,** and a test that was green can become red.
The names are in the table. What can become red is described below: `GHX-SESSION-01` on a route, `GHX-ACCESS-01` on a write,
and a snapshot with a wrong word in it.

| v0.8.1 | v0.9.0 |
|---|---|
| `SkipChecks: map[string]string{attack.SlowClients: "why"}` | `NotChecked: []attack.NotChecked{{Check: attack.SlowClients, Reason: "why"}}` |
| `Refusals: func(string) []attack.Page` | `Refusals: func(string) []attack.Refusal` |
| `attack.Exception{Finding: "GHX-ACCESS-02"}` | `attack.Exception{ID: "GHX-ACCESS-02"}` |

The old names are gone. The files of a snapshot and of a baseline keep their form.

### Added

- **`Actor.Groups`** is for objects that belong to a group, such as a team. Name the group in `Owners` of the object, and `New`
  gets its name. An actor may then use the objects of their groups, and nobody else may. An object that belongs to one user of
  the group is still attacked by the others in it.
  - An actor in several groups is tried with one other user from each of them.
  - Each group needs two users who can own the same kind of object. With only one, the result is INCONCLUSIVE, because nothing
    would show whether the group gets at what belongs to one user. If that is right for your application, add
    `attack.GroupMembers` to `NotChecked`, with a reason.
  - If the test does not name the group as an owner, a finding says that this may be the reason.
- **`Session.Expire` and `GHX-SESSION-05`:** does a login still work after its time is over? You write the function that lets the
  logins of a user run out.
- **`Spec.Races` and `GHX-RACE-01`:** does a limit, such as the last ticket or a coupon that is valid once, also hold for 20 requests at
  the same moment? You write a function that creates a fresh limit, and one that counts in the database how often it was used.
- **`Spec.Log` and `GHX-LOG-01`:** is a login, a password, a CSRF token or the code of a link that the attacks sent in the log of
  the application? `Prove` tries it without each defence. `ProveRoutes` only looks at the log of the complete application.

Both attacks are new settings, so they change nothing until you use them. A baseline then needs one update.

- **The report says how to repair what is broken,** in the new line `repair`, if `evidence` does not say it already.
  [docs/attacks.md](docs/attacks.md) is a new page with every attack, and `attacks.json` has the new field `repair`. The line
  `evidence` stays as it was, so exceptions and a baseline still fit.
- **`GOHARDENX_SARIF`** is a variable with the full path of a folder. Each test then writes its findings there in SARIF 2.1.0. If
  something was not judged, the name of the file ends in `.partial.sarif`, and it must be uploaded as a partial result.
- **`WriteAgentRules`** writes rules for coding agents into a new file, such as `AGENTS.md`. It never changes a file that
  exists.
- **The file of `WriteStarter` has more samples in comments:** `Snapshot`, `Sessions`, `Races`, `Log`, `Hosts` and a test with
  `ProveRoutes`.

### Changed

- **`GHX-SESSION-01` tries the login from before the logout on each route** that let its user in before, and not only on
  `LoginCheck`. It finds an API that checks the login in its own way. Each route gets one request, when `Within` is over, with
  a fresh object. That includes routes that write. Each `GET` also gets the same login once before the logout, because an
  application may remember a login that it has seen. Routes that need a CSRF token are listed.
- **`GHX-ACCESS-01` tries an invented session cookie on writes, too.** Until now, it only tried each `GET`. That is one more
  check for each write that refuses a visitor, if the login is a cookie.
- `ProveRoutes` also calls the logout and `Expire` for a `Proof` that names only other routes. That takes a little more than one
  second for each of the two and for each defence.

### Fixed

- **A clock on a page no longer makes the result INCONCLUSIVE when a minute, an hour or a day begins.**
- **The snapshot says "own" for the right objects if `Actor.User` is not the name of an actor.** Until now, it said "of another
  user". The results of the attacks were right. Such a snapshot needs one update.
- A panic in `Session.Expire` no longer ends the whole test.
- An invented session cookie is no longer INCONCLUSIVE on a route that answers it like a visitor without a login.

## [0.8.1] - 2026-12-31

**After this update, a test that was green can become red or INCONCLUSIVE.** The reasons are in the first two points.

### Changed

- **`GHX-REDIRECT-01` tries eight more forms of an address.** Each gets past a check that looks right, such as one that asks
  `url.Parse` for a host and then calls `http.Redirect`. They are only tried if no other form works, so an `Exception` and a
  baseline still fit. If the test is red now, `guard.LocalPath` is the repair for an address on your own site.
- **These are up to eight more requests for each parameter,** as a visitor and again as a user. If your application has a
  rate limit, the result can now be INCONCLUSIVE with the status 429. Raise the limit in the test.
- `GHX-ACCESS-01` says in `does_not_prove` what it cannot see if the session cookie has a signature or a checksum.

### Fixed

- **An invented session cookie keeps the form of the real one,** for `GHX-ACCESS-01` and `GHX-LOGIN-01`. It is valid base64,
  also for a strict decoder, and has only the characters of `rand.Text` if the real one does. Until now, an application that
  checks the form could refuse the value for that alone, and the attack did not see what it does with an unknown session.
- The documentation of `guard.LocalPath` says to use the result as it is, and not to parse it again.

## [0.8.0] - 2026-12-31

**After this update, a test that was green can become red.** There are three reasons, and each is described below: `Prove`
and `ProveRoutes` with a build that calls `t.Parallel` or a part that calls `t.Skip`, an invented session cookie, and an
open redirect that was not tried before.

### Added

- **`guard.LocalPath(next, fallback)`** is for an address from the request, such as `next` of a login form. It returns
  `next` only if it is a path on this site.
- **`GHX-ACCESS-01` also tries an invented session cookie.** Each `GET` that refuses a visitor without a login gets one more
  request, with a value in the session cookie that your application never gave. It finds a page that asks only whether
  there is a cookie, or takes an unknown session for a user.
  - The visitor is called `invalid session` in the report. An `Exception` can accept it with that name,
    `attack.InvalidSession`. An update of a baseline does not accept it. A snapshot stays the same.
  - The result is INCONCLUSIVE if a page without `Request.Shows` answers with 200, and that answer is not known as a refusal.
    Set `Request.Shows` there and on `LoginCheck`.
  - These requests come after all others. Writes and tokens in a header are not tried.
  - No actor can have the name `invalid session` any more.

### Changed

- **`GHX-REDIRECT-01` tries one more form of an address,** `/./\attacker.example/`. `http.Redirect` shortens it to
  `/\attacker.example/`, and a browser takes that for another site. It is only tried if no other form works, so an
  `Exception` and a baseline still fit.
- The report says so if `GHX-CORS-02` was not tried, because a browser sends every write of the application without asking
  first.

### Fixed

- **`attack.Prove` and `attack.ProveRoutes` could pass without a proof.** This was so from v0.2.0 to v0.7.0, in these cases:
  - `build` calls `t.Parallel` for the complete application too. Run these tests again after the update. `build` may
    now call `t.Parallel` whenever it wants.
  - A function in the `Spec`, such as `Login`, calls `t.Skip`. The result is now UNPROVEN.
  - `go test -run` or `-skip` leaves the part `complete` out. The result is now UNPROVEN.
- With a `build` that calls `t.Parallel` only without a defence, `Prove` had a data race, and listed every route as one
  where no loss was noticed. The verdicts were right.

## [0.7.0] - 2026-12-30

**After this update, a test that was green can become red.** There are three reasons, and each is described below: an
Exception for a visitor without a login, a snapshot with an accepted finding for one, and an open redirect that was not
tried before.

### Changed

- **A visitor without a login who gets in is always `GHX-ACCESS-01`.** Until now, that was so only for `access.SignedIn`.
  With `access.Roles` and `access.Owner`, the visitor was in the finding of the others, `GHX-ACCESS-02` to `04`. Now the
  visitor has a finding of their own, and it stands first. `access.Nobody` and `access.Link` keep their own IDs.
  - An `Exception` that accepts the visitor under another ID no longer fits. The test fails and prints the lines to copy.
  - A baseline stays valid. The next update writes the new ID.
  - A snapshot with an accepted finding for a visitor needs one update. The test says that this is because of the version.
- **`GHX-REDIRECT-01` also tries a parameter that the request already has,** such as `next=/me` in a login form. It does so if
  the answer led to the page in it. If not, the value may be needed, and the report asks for the name in
  `Request.RedirectIn`.
- The report says more when something was not checked:
  - It names objects whose lists were not checked, because they have no `Read`, or because its rule lets everybody see all.
  - If only the text in `Shows` proves that somebody got in, and the status is an error, a note says so. The page of the
    refusal may have that text too.
  - `ProveRoutes` says when a time limit of the server is why a defence is UNGUARDED. Only `Prove` tries slow clients.

### Fixed

- `GHX-LOGIN-02` could report a login form by chance, if its answers have a random length and a random word. This was so in
  up to 1 of 100 runs on such a page, and is now less than 1 in 10,000.
- A refusal without an error status was often not recognized if its page has a text that changes, such as a tip of the day.
  Then the test was INCONCLUSIVE by chance. Now the page is asked for more often in that case, at most 24 times for each
  `LoginCheck`.

### Adapters

- `echoroute` v0.2.0 needs Echo v5.5.0.
- `fiberroute` v0.2.0 needs Fiber v3.8.0, which needs fasthttp v1.83.0.
- `chiroute`, `echov4route`, `ginroute`, `muxroute` and `restfulroute` v0.1.1: only the description changed. In all seven
  adapters, it now writes the name GoHardenX.

## [0.6.0] - 2026-12-29

### Added

- **Time limits for slow clients.** A client that sends slowly, does not read the answer, or does nothing keeps a
  connection for as long as the server waits.
  - `guard.Server` returns an `http.Server` with four time limits.
  - `Basics.TimeOn` gives single routes another time, such as 10 minutes for an upload. `Off` with `"time"` lifts the limits
    for a route that never ends. Both are only for requests that all checks have let in.
  - `attack.Server` attacks the server that your program starts, and not only its handler. Four attacks check that it ends
    the connection of a slow client: `GHX-SLOW-01` to `04`. They take one or two seconds, even if the limits are minutes
    long, and the report shows the limits. The key `SlowClients` of `SkipChecks` leaves them out.
- **A check of the host name.** It stops pages that point their own name at your server (DNS rebinding), and foreign names
  in links that are built from `Request.Host`.
  - `Basics.Hosts` has the names of your application. A request for another one gets 421.
  - `Spec.Hosts` tells the attacks these names. `GHX-HOST-01` then asks for others and expects that they are refused.
  - `attack.Without` can take `"host"` out, and `Off` switches it off for a route, such as a health check.
- **`Basics.TrustedOrigins`** lets pages of another site of yours send requests, such as `https://app.example.com` for an
  API on `https://api.example.com`. The report and the snapshot list them. `GHX-CSRF-01` and `02` also try origins that
  look like the ones in the list.

### Changed

- The report names what was not tried: foreign hosts without `Spec.Hosts`, and slow clients without `attack.Server`.
- Some errors at the start of `guard` list the new defences too.
- The examples `start` and `notes` use `guard.Server`, `Basics.Hosts` and `attack.Server`.

Nothing becomes red because of the update alone: the new attacks run only with `Spec.Hosts` and `attack.Server`. A
snapshot and a baseline that you have stay valid. If you set one of the two, the test asks once for an update of the
baseline, so that these attacks are known there.

## [0.5.0] - 2026-12-29

### Added

- **Package `guard`: defences for the application itself.** There are two ways:
  - `guard.WithoutRules` goes around any `http.Handler`, with any framework. It sets security headers and `no-store`,
    refuses requests from other websites that could change something, and limits the size of a body. Who may open a
    page is still up to your application.
  - `guard.WithRules` has the same and needs a `route.Mux`. For each request, it also checks whether the rule of the route
    allows it. A route without a rule is an error at the start.

  `guard.Cookie` makes a session cookie with `HttpOnly`, `Secure` and `SameSite`. Your login has to call it.
- **`attack.Without`** takes one defence of `guard` out in a test, for `Prove` and `ProveRoutes`.
- With `guard.WithRules` and `attack.Handler`, the test fails if `Spec.Routes` lacks a route that the guard serves.
- With `guard.WithRules`, a route in `LeftOut` may have a rule. The report and the snapshot show it as a rule that no
  attack checked.
- The report and the snapshot list what is switched off in `guard`, with the reason.

### Changed

- **With `guard.WithRules`, `attack.Run` needs `Spec.Snapshot`.** The application and the test read the same rules, so
  no attack notices a wrong one. The file shows each change. It does not show what was wrong from the start.
- A `route.Mux` that was given to `guard.WithRules` takes no new routes and serves nothing itself.
- The examples `start` and `notes` use `guard.WithRules`, and `chi` uses `guard.WithoutRules`.

Nothing changes if you do not use `guard`. A snapshot that you have stays valid, and an update writes the same file.

## [0.4.0] - 2026-12-28

### Added

- **A test that fails in GitHub Actions also shows on the summary page of the run:** what is BROKEN, INCONCLUSIVE,
  UNPROVEN or UNGUARDED, on which route, for whom, and how to repeat it. This is so for `Run`, `Prove` and
  `ProveRoutes`, and there is nothing to set. The log and the results of the tests stay as they were. The README says
  how to switch it off.

### Fixed

- **`GHX-SESSION-03` and `GHX-LOGIN-02` could judge wrongly, by chance, if the page has random text.** They now compare
  more answers. For `GHX-SESSION-03`, a page is opened up to 24 times before `TakeRole` if `Shows` is not set.

## [0.3.0] - 2026-12-27

### Read this before you update from v0.2.0

**A test that was green can fail now, although your application did not change.** Your tests need no change to
compile.

| What is red | Why | What to do |
|---|---|---|
| `GHX-ACCESS-07` under a rule without an owner, such as `access.Roles("admin").On("ticket")` | It is tried there now too. A refused user gets another answer for an object that exists than for one that does not. This needs `Object.Missing`. | Give the same answer to both. If existence is no secret, say so with `RevealsExistence` in the rule. An update of the baseline cannot take this in, because the file knows the ID already. |
| `ProveRoutes`, for a route without a `Proof` | Every route that is attacked needs one. | Copy the lines from the report. Give a `Proof`, or a reason in `Proof.Unproven`. |
| `ProveRoutes`, because `Runs` is empty | Code in place of the defence called `Trace.Ran` for the attack that succeeded. | Copy the names from the report. |
| "the baseline does not say what exactly it accepts" | A file of v0.2.0 has only the ID, the route and the users. That is too little for attacks that can succeed in several ways. | **Look at each line in the report first:** it shows what succeeds now, and that may be more than you accepted. Then update the file. The date stays. |
| "an exception does not say what exactly it accepts" | For the same reason, such an exception needs `Evidence`. | Look at the finding, and copy the line from the report. |
| "an exception is not needed", and the finding next to it | The text after `evidence:` changed for `GHX-ACCESS-05`, `GHX-COOKIE-01` to `03`, `GHX-CORS-02`, `GHX-CSRF-01` and `02`, `GHX-METHOD-01` and `GHX-REDIRECT-01`. For `GHX-CORS-01`, it changed if the address of the application is a name with a port, such as `localhost:8080`. | Copy the new line into `Evidence`. |
| A GET that the baseline accepted, and that also changes the object | The file could not say so, and it is worse than a GET that only shows something. An update cannot take it in. | Repair it, use an Exception, or delete the file and create it again. |
| A second finding of `GHX-REDIRECT-01` or `GHX-METHOD-01` on a route | v0.2.0 stopped at the first success. Now all parameters and all methods are tried. An update cannot take the second one in. | As above. |
| A change that cannot be judged (INCONCLUSIVE) | The same place on the page also changes by itself, and gohardenx cannot tell the two apart. Some of these were BROKEN before. | Let `Read` be a page that shows only the object. |
| An attack that changes something inside a word with a clock | v0.2.0 did not notice it. See "Fixed". | Repair it. |

The attacks that need `Evidence` in an Exception are `GHX-ACCESS-05` and `06`, `GHX-BODY-01`, `GHX-COOKIE-01` to
`03`, `GHX-CORS-01` and `02`, `GHX-CSRF-01` and `02`, `GHX-LINK-01`, `GHX-LOGIN-01` and `02`, `GHX-MASS-01`,
`GHX-METHOD-01` and `GHX-REDIRECT-01`. `GHX-ACCESS-01` to `04` and `GHX-LINK-02` need it if the route is not a
GET, or if a GET changes the object.

**A test that failed can be green now.** v0.2.0 could report an attack that did not succeed. See "Fixed".

A test that reads the text of an error of `Login`, `Auth` or `New` in the report needs a change.

### Added

- **Four attacks on logins that should have ended.** They run only for what you set in the new
  `Spec.Sessions`; the report lists what is not set.
  - `GHX-SESSION-01`: a login works after the logout.
  - `GHX-SESSION-02`: a login works after the account was disabled.
  - `GHX-SESSION-03`: a page for a role opens after the role was taken away.
  - `GHX-SESSION-04`: other logins work after a change that should end them, such as a new password.

  They run after all other attacks, and take up to five seconds for each entry. `ProveRoutes` needs a `Proof`
  or a reason for the routes that they attack, also for `LoginCheck`. The report lists the routes for which it was not
  tried whether they still open after the role was taken away. Because of these attacks, a baseline needs an
  update only if you set `Sessions`.
- **Two attacks on the login form.** Both run only if you ask for them; otherwise the report has a line.
  - `GHX-LOGIN-01`: the login keeps a session ID that was known before. Set `Session.SignIn`. If no page gives a visitor
    a session, the report says that this part was not tried. It also says so if the application signs nobody in who
    sends an ID that was invented. The cookie that this login sets is checked for `HttpOnly`, `Secure` and
    `SameSite` too.
  - `GHX-LOGIN-02`: the answer tells whether an account exists. Set `Request.AccountIn`, and `Request.PasswordIn` if the
    form has a password. It sends up to 12 wrong passwords for the account, and may lock it, so it is the last
    attack of a run. If the login has a rate limit, raise it in the test. The time of the answers
    and most headers are not compared. Because of these two attacks, a baseline needs an update only if you set
    `SignIn` or `AccountIn`.
- **Secret links.** The new rule `access.Link("draft", "code")` says that whoever sends the code of an object may
  use the route, signed in or not. The code can be in the path, in `Query` or in `Header`. Nothing changes without such
  a rule, and a baseline has to be updated only with one.
  - `GHX-LINK-01`: the route opens without the right code: with none, an empty one, one with a wrong or an invalid character,
    or one that was cut off.
  - `GHX-LINK-02`: the route opens with the code of another object.
  - `GHX-ACCESS-07` is found there too, if the answer to a wrong code tells that the object exists.

  Every try gets a new object, so a code may work only once. No code gets into the report or a file, not even a wrong
  one. The report lists the wrong codes that could not be tried, such as half of a code with one character, and the pages that open with
  a code and may be stored by a cache. An object without a code is not tried: always refuse an empty stored code.
- **Three tools that take a defence out from the outside,** for the build function of `Prove` and `ProveRoutes`. They
  panic outside a test, and say at the end of the test if they found nothing to take out.
  - `attack.DropHeaders` removes headers from every answer, also from streams and from answers such as 103.
  - `attack.ChangeRequests` edits a copy of every request before the application gets it.
  - `attack.ReplaceQueries` returns a `*sql.DB` that sends another text for each `attack.Query`, and calls
    `Trace.Ran` with its `Name`. It uses the connections of your pool and gives them back.
- `Proof.Unproven` says why no proof is needed for some attacked routes. The report always lists them
  with the reason.
- `Prove` lists the attacked routes on which the loss of no defence was noticed.
- The report lists pages whose Content-Security-Policy allows inline scripts with `'unsafe-inline'`. It
  is no finding. A nonce, a hash or `'strict-dynamic'` makes a browser ignore that word, so such a page is not
  listed.
- The report lists routes for which it did not check whether a refused user can tell that an object
  exists, because `Missing` is not set or does not fit.

### Changed

- An entry of a baseline has a new field `what`, if the attack can succeed in several ways. It says what
  exactly is accepted, such as `the field newsletter`. The report shows it after `only:`.
- `GHX-REDIRECT-01` and `GHX-METHOD-01` go on after the first success, so one route can have several findings.
- The evidence of a finding names the way in which the attack succeeded, and that of a cookie its name. A port in a
  foreign origin is left out, because a test server has another one in each run.
- If `Login`, `Auth` or `New` returns an error, the report shows its type and the types of the errors in
  it. The text is still withheld, except that of `attack.Printable`.
- For `GET /` without `attack.Tail`, the report says how to attack the start page.
- The comment of `Spec.LeftOut` advises against a list that is computed.

### Fixed

- **An accepted finding could hide something worse.** In v0.2.0, a baseline knew only the ID of an attack, the route and the users,
  and an Exception could do without `Evidence`. If a request could store the field `newsletter`, and you accepted
  that, the test stayed green when it could later also store `admin`. The same happened if somebody
  could only see an object at first, and could change it later. Now what goes beyond the accepted finding is a new finding,
  and an update of the file does not take it in.
- **A correct application could be BROKEN because of a clock.** This happened if a page shows a time
  with parts of a second, and the clock of the computer moves in steps, as it can on Windows.
  With some request times, the clock moved on in each round with the attack and in no round without it. The
  findings were `GHX-CSRF-01`, `GHX-CSRF-02`, `GHX-METHOD-01`, `GHX-ACCESS-04` and `GHX-ACCESS-05`. Now
  gohardenx watches such a page without an attack, and waits between the rounds. That takes a few seconds
  at most for each such check.
- **A test could be green although an attack changed something,** if that stands in one word with a time that
  changes at every look, as in `10-1700000000123`. Now gohardenx looks at the letters and the digits of such a word
  one by one. **One limit is left:** if an attack changes such a word only the first time, the test can stay green.

### Measured

gobreakx 0.1.7: `GHX-LOGIN-01`, `GHX-LOGIN-02` and `GHX-LINK-01` each found one case, in the first and in the last
measurement. We knew these three cases when we designed the attacks, so this shows only that the attacks work. In the
secure twin, the new attacks found nothing. The older attacks found the same cases as with v0.2.0. [The
measurement](https://github.com/synt0x-lab/gohardenx/blob/main/measure/gobreakx/README.md) says what it cannot show.

## [0.2.0] - 2026-12-25

**A test that was green can fail now, although your application did not change.** Your tests need
no change to compile. These are the reasons:

- Five new attacks run by themselves: `GHX-CORS-01`, `GHX-CORS-02`, `GHX-METHOD-01`,
  `GHX-REDIRECT-01` and `GHX-CACHE-02`. The report marks each of their findings with a line that
  begins with `new:`. If you cannot repair one now, use `Spec.Exceptions` or `Spec.Baseline`.
- Mistakes of v0.1.0 are repaired. See "Fixed": because of two of them, a test could be green
  although something was wrong. Another one made a correct application fail by chance.

The attacks send more requests. The security test of a real application with 13 attacked routes and
17 proofs took 34 seconds instead of 27. A test that reads the text after `UNGUARDED`, or the number of checks, needs a change.

The adapters did not change and stay at v0.1.0.

### Added

Attacks that run by themselves:

- `GHX-CORS-01` and `GHX-CORS-02`: a foreign origin may read an answer with personal data, or send
  a request that takes effect, with the login of a user. They need a login that a browser sends by
  itself, such as a cookie. The report says what `SameSite` of the session cookie means for that.
- `GHX-METHOD-01`: somebody who was refused gets past the check with a POST or a GET that names
  another method, such as in `X-HTTP-Method-Override` or `_method`. The report also lists who is refused with
  GET and gets another answer with HEAD.
- `GHX-REDIRECT-01`: an address in the request leads the user to a foreign host. gohardenx tries the
  usual names in the query, in a form and at the top of a JSON object, on writes too, and on a public
  page also as somebody who is signed in. It does not look for an address in the body of an answer.
  `Request.RedirectIn` names others.
- `GHX-CACHE-02`: a public page shows personal data to somebody who is signed in, and may be stored.

Attacks that need a word from you. Without it, the report lists the routes:

- `GHX-MASS-01`: a request stores a field that the user must not set, such as a role, or an owner that
  gives the object to somebody else. Name the field in `Request.Extra`.
- `GHX-BODY-01`: the application reads more of a body than it should. Set `Request.MaxBody`. It
  needs `attack.Handler`.

For your tests:

- `attack.WriteStarter` writes a first security test, with a line for each route and steps that
  say what to fill in. It suggests no rules.
- `attack.ProveRoutes` checks for each route that you name that the test notices a missing
  defence. `attack.Prove` is content with one route, and stays as it is.
- `attack.Trace` shows whether an attack reached the code in place of a defence.
- `Spec.LeftOut` names routes that are not attacked on purpose, with a reason. The report
  always lists them, and its first line has the number.
- `Spec.Snapshot` is a file with what each user can do. The test fails if that changes, also if
  the rule changes together with the code.
- `Spec.Baseline` is a file with findings that an application has already. The test fails only for
  others. The file can only get shorter, and is valid for a year at most.
- The environment variable `GOHARDENX_UPDATE` lets a run write one of the two files. Such a run
  always fails, and it is not allowed in CI.
- `route.Fallback` is the pattern for the handler of "no such page", which chi, Gin, Echo and
  gorilla/mux keep apart from their routes.

### Changed

- A write that a foreign page can only send after asking (CORS) used to be listed as not checked.
  Now gohardenx asks too, and the list only has the routes where no foreign origin was allowed.
- The text after `UNGUARDED` no longer says that no test would notice the loss. gohardenx
  knows only its own attacks. It now names the possible reasons.
- If a page in `Read` shows a list in random order, such as one from a map of Go, only what is in the list
  counts, and not the order. Before, this was often INCONCLUSIVE.
- Some reasons say more about what to do: a login that worked earlier in the run, a `Read` that does not
  show what the route writes, an ID in a route for a role, and a page that changes by itself.

### Fixed

- **A false alarm:** if a page in `Read` changed by chance, such as a list in random order, a correct
  application could be BROKEN. With one application, that happened in about one run of ten. A
  difference that nothing else proves is now only believed after twelve rounds instead of four.
- A panic in `Login`, `Auth`, `New` or `Refusals` ended the whole test, and Go printed its value, which may
  hold a password. Now the run is INCONCLUSIVE, and the report has only the type of the value.
- The warning that a CSRF token may belong to a visitor was sometimes missing, if the page gives a
  new random token each time. The defence against CSRF then hides a missing permission check. So in
  rare cases, a test of v0.1.0 was green although an attack was not really tried.
- v0.1.0 opened a public page only as a visitor. It did not notice a public page that shows personal
  data to somebody who is signed in, and may be stored. That is `GHX-CACHE-02` now.
- With `attack.Loopback` on Windows, the report did not say that nothing listens on the address. The
  tests of the core now also run on Windows and macOS in CI, for information only. Those of the adapters
  run on Linux only.

### Measured

gobreakx 0.1.7: 5 of the 5 cases that v0.1.0 was made for, as before, and one more with the new
attacks (`GHX-CORS-01`). In the secure twin, nothing was broken. `GHX-MASS-01` also succeeded, but
only because our test names the field, so we do not count it.

## [0.1.0] - 2026-12-23

The first version.

- `attack`: attacks an application from its own tests. 21 attacks in six groups: access,
  requests from other sites, headers, storing of personal data, session cookies, and routes
  without a rule. `attack.Prove` shows that a test notices when a defence is gone.
- `access`: the rules that say who may use a route.
- `route`: an `http.ServeMux` that knows its routes.
- Adapters for chi v5, Gin, Echo v4 and v5, gorilla/mux, go-restful v3 and Fiber v3, and a
  sample for each. For Huma v2, there is a sample.
- `attacks.json`: every attack for other programs, with CWE, OWASP Top 10 and ASVS numbers.
- A measurement with gobreakx 0.1.6: 3 of 5 cases at first, and 5 of 5 after changes that were
  made because of it.

It needs Go 1.26 or later.
