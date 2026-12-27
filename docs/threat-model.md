# Threat model

What can go wrong when gohardenx runs, what it does against it, and which test proves that.
"Not protected" means exactly that.

gohardenx runs inside `go test`, with the rights of the developer or of the CI job. Whoever can
change the tests can do everything that this user can. gohardenx does not change that.

| Danger | Protection | Proof |
|---|---|---|
| The report shows a cookie, a token, a password or personal data, and the CI log is public. | A report has names from your `Spec`, status codes and fixed sentences. It never has the content of an answer. | `TestHostileAnswers` in `attack`, `TestFixtures` in `examples/notes` |
| An error of `Login`, `Auth` or `New` has a password in it. | Its text is withheld, except if it comes from `attack.Printable`. The report has the names of the types of the error and of those in it. | `TestPrintableErrors` |
| One of these, or `Refusals`, panics with a password in the value. Go would print it. | The run goes on and is INCONCLUSIVE. The report has only the type of the value. This is not so for code that they start in the background. | `TestPanicsAreWithheld` |
| An answer has control characters that change what a terminal shows, or it forges lines of a report. | As above: the answer is not printed. | `TestHostileAnswers` |
| Your own `Spec` has a secret or control characters in a name or a reason. | **Not protected.** They are printed. | |
| An answer of a server is huge or never ends. | With `Loopback`, an answer may take ten seconds and have 10 MiB. More than that is INCONCLUSIVE. | `TestLoopbackLimits` |
| The same with `Handler`. | **Not protected.** The handler runs inside the test. `go test -timeout` ends it. | |
| The address leads to a computer of somebody else. | `Loopback` checks the address of every connection. It follows no redirect and no proxy. | `TestLoopbackRefusesOthers`, `TestLoopbackChecksEveryConnection`, `TestLoopbackIgnoresOtherAddress`, `TestLoopbackFollowsNothing` |
| An attack asks for a redirect to a foreign host, and the request goes there. | No answer is followed. The foreign host is a random name below `attacker.example`, which is [reserved](https://www.rfc-editor.org/rfc/rfc2606#section-3) and leads nowhere. If the application itself opens addresses from a request, it may look up that name: you are **not protected** against that. | `TestRedirectIsNotFollowed` |
| A route in `LeftOut` or without a rule gets a request all the same. | The attacks do not send `OPTIONS`, `HEAD`, POST or GET to an address where such a route would answer it. The report lists what was not checked because of that. | `TestNewRequestsOnlyWithARule`, `TestOtherMethodNotTried`, `TestHead` |
| A test with very large bodies uses up the memory or the time of the computer. | The attack makes the body while the application reads it, one at a time in the whole test process. It sends 64 KiB more than `MaxBody`, and nothing if that is over 64 MiB. A request ends after five seconds, and no other route is tried after that. If tests of several packages run at the same time, each of them may send one: you are **not protected** against that. | `TestLargeBodiesTakeTurns`, `TestLargeBodyTooSlow`, `TestLargeBodyNotTried` |
| A handler does not stop after those five seconds. | **Not protected.** It gets no more of the body, but nothing can end the handler itself. `go test -timeout` ends it. | |
| A field in `Extra` is stored, and the user keeps more rights than before. | These attacks run after all others of the same run. Your application still has what they stored when `Run` returns: use a fresh one for each test. | `TestExtraComesLast` |
| A server on this computer passes requests on to the real system, for example through a tunnel. | **Not protected.** gohardenx sees only the local address. | |
| The test uses the real database, mail server or payment provider. | **Not protected.** The attacks create, change and delete objects. Use a test database. | |
| The code of an attack becomes part of the real program. | `Run`, `Prove`, `ProveRoutes` and `WriteStarter` stop with a panic outside a test binary. | `TestOnlyInTests`, `TestProveRoutesOnlyInTests`, `TestStarterOnlyInTests` |
| A defence is switched off in the real program. | gohardenx has no switch for that, and no setting or environment variable. The code that removes a defence is yours: keep it in a `_test.go` file. If you do not, you are **not protected**. | |
| A run is green, although something was not tried. | A run without any check is red. What cannot be judged is INCONCLUSIVE, and the report lists what was left out, also the routes in `LeftOut`. Adapters return an error for routes that they cannot translate. | `TestZeroChecksAreNotGreen`, `TestIncompleteSpecs`, `TestLeftOutIsShown`, `TestErrors` in the adapters |
| An attacked route shows no loss of a defence, and nobody notices. | `ProveRoutes` fails if such a route has neither a `Proof` nor a reason in `Unproven`. The report lists the reasons. `Prove` only lists the routes. If a reason is wrong, you are **not protected**. | `TestProofCases` |
| A page changes by chance, and that looks like a successful attack. | A difference that nothing else proves must show in twelve rounds, and in none without the attack. Text that is chosen by chance can still make a result INCONCLUSIVE. | `TestChance`, `TestChanceWithMissing`, `TestSurely` |
| A page shows a clock that moves in steps, in time with the attack. | gohardenx watches such a page without an attack, and waits between the rounds for longer than a step. | `TestClockInTimeWithAttack`, `TestSlowClock` |
| A clock on the page hides what an attack changed. | Only what the clock explains is left out, also inside a word such as `10-1700000000123`. If gohardenx cannot tell, the result is INCONCLUSIVE. You are **not protected** if an attack works only once and changes only a part of a word with a time in it. | `TestClockHidesNoAttack`, `TestClockInWords`, `TestClockAndNewestOnly` |
| A route is missing from the list, or a rule is wrong. | **Not protected.** gohardenx cannot know. | |
| The name of a route becomes code in the file that `WriteStarter` writes. | It is only in the file as a quoted string. | `TestStarter`, `FuzzStarter` |
| `WriteStarter` replaces a file, or writes somewhere else. | It creates one new file, in the folder of the test that calls it. A file that exists is not changed, and a link is not followed. | `TestStarter`, `TestStarterWriteFails` |
| The file of `WriteStarter` is taken for a finished test. | It fails at least until every route has a rule, and it suggests none. The call itself always fails. After that, the test can be green although a step is missing: you are **not protected** against that. The report lists what was not checked. | `TestStarter`, `TestStarterStepByStep` |
| A rule and the code become wrong together. | `Spec.Snapshot` shows the change, and the test fails. You are **not protected** if what was wrong is already in the first file, or if nobody reads the difference. | `TestSnapshot`, `TestPermissions` |
| The baseline hides a new finding, or lives forever. | An update only makes it shorter, except for attacks that are new in a version. It accepts nothing after its date, which is a year away at most. Somebody can delete the file and create it again: you are **not protected** against that, but the commit shows it. | `TestBaselineOnlyShrinks`, `TestBaselineDates` |
| CI writes a file by itself and is green. | `GOHARDENX_UPDATE` is an error in CI, and a run that wrote something is never green. | `TestUpdateVariable` |
| Someone edits a file so that it forges lines of the report. | Text from a file is printed on one line, without control characters, and shortened. | `TestHostileFiles`, `FuzzFiles` |
| Personal data or a credential gets into a file, and is committed. | The files only have names, routes, rules and reasons from your `Spec`. If one of those is personal data, you are **not protected**. | `TestNoSecretsInFiles` |
| A run is stopped while it writes a file. | The new file takes the place of the old one only when it is complete. | `TestInterruptedWrite`, `TestWritingAtOnce` |
| A dependency is malicious. | The core has none. Each adapter depends on its framework and what that brings along. | `TestCoreHasNoDependencies` |
| A release is replaced by something else. | `go` compares modules with the public checksum database. The files of a release have signed checksums. | Not a test: [SECURITY.md](../SECURITY.md#check-a-release) says how to check them. |
