# Threat model

What can go wrong when gohardenx runs, what it does against it, and which test proves that.
"Not protected" means exactly that.

gohardenx runs inside `go test`, with the rights of the developer or of the CI job. Whoever can
change the tests can do everything that this user can. gohardenx does not change that.

| Danger | Protection | Proof |
|---|---|---|
| The report shows a cookie, a token, a password or personal data, and the CI log is public. | A report has names from your `Spec`, status codes and fixed sentences. It never has the content of an answer. | `TestHostileAnswers` in `attack`, `TestFixtures` in `examples/notes` |
| An error of `Login` or `New` has a password in it. | Its text is withheld, except if it comes from `attack.Printable`. | `TestPrintableErrors` |
| An answer has control characters that change what a terminal shows, or it forges lines of a report. | As above: the answer is not printed. | `TestHostileAnswers` |
| Your own `Spec` has a secret or control characters in a name or a reason. | **Not protected.** They are printed. | |
| An answer of a server is huge or never ends. | With `Loopback`, an answer may take ten seconds and have 10 MiB. More than that is INCONCLUSIVE. | `TestLoopbackLimits` |
| The same with `Handler`. | **Not protected.** The handler runs inside the test. `go test -timeout` ends it. | |
| The address leads to a computer of somebody else. | `Loopback` checks the address of every connection. It follows no redirect and no proxy. | `TestLoopbackRefusesOthers`, `TestLoopbackChecksEveryConnection`, `TestLoopbackIgnoresOtherAddress`, `TestLoopbackFollowsNothing` |
| A server on this computer passes requests on to the real system, for example through a tunnel. | **Not protected.** gohardenx sees only the local address. | |
| The test uses the real database, mail server or payment provider. | **Not protected.** The attacks create, change and delete objects. Use a test database. | |
| The code of an attack becomes part of the real program. | `Run` and `Prove` stop with a panic outside a test binary. | `TestOnlyInTests` |
| A defence is switched off in the real program. | gohardenx has no switch for that, and no setting or environment variable. The code that removes a defence is yours: keep it in a `_test.go` file. If you do not, you are **not protected**. | |
| A run is green, although something was not tried. | A run without any check is red. What cannot be judged is INCONCLUSIVE, and the report lists what was left out. Adapters return an error for routes that they cannot translate. | `TestZeroChecksAreNotGreen`, `TestIncompleteSpecs`, `TestErrors` in the adapters |
| A route is missing from the list, or a rule is wrong. | **Not protected.** gohardenx cannot know. | |
| A dependency is malicious. | The core has none. Each adapter depends on its framework and what that brings along. | `TestCoreHasNoDependencies` |
| A release is replaced by something else. | `go` compares modules with the public checksum database. The files of a release have signed checksums. | Not a test: [SECURITY.md](../SECURITY.md#check-a-release) says how to check them. |
