# Contributing

Thank you. These help the most: a **missed attack** with a small application that shows it, a
**false alarm**, and an adapter for a framework. Please open an issue first, so that nobody
works for nothing. Some problems must not be public: see [SECURITY.md](SECURITY.md).

## Rules for all changes

1. **No attack without both sides.** For each one, there is a faulty application where it
   reports, and a correct one where it is silent. Tests run both.
2. **What was not tried is not green.** If a result is uncertain, it is INCONCLUSIVE.
3. No content of an answer, cookie, token or password in any output.
4. The core and `route` use only the standard library.
5. A dependency has a fixed version that is at least 14 days old.
6. Nothing in the texts says more than was measured.

Write simple English: short sentences and common words.

## A new attack

1. Add the faulty and the correct application to the tests of `attack`.
2. Write the attack. A result needs evidence: a changed object, or a text that only a
   successful answer shows. A status code alone is not enough.
3. Give it the next free ID in `attack/catalog.go`: its title, CWE, OWASP Top 10 and ASVS
   numbers, the version that it is new in, what it proves, what it does not prove, and how to repair it. Then run
   `go test ./attack -run 'TestAttacksJSON|TestAttacksPage' -update`.
4. An attack on a route that has no rule, or that `LeftOut` names, must not send anything. If the
   attack asks for something in the `Spec`, the report lists the routes where that is missing.
5. Take the check out of the correct application with `attack.Prove`. It must be GUARDED.
6. Before it runs against GoBreakX for the first time, write down what you expect. See
   [the measurement](measure/gobreakx/README.md). An expectation is never changed afterwards.

An ID that was released keeps its meaning forever. `attack/testdata/released.txt` has them.

## A new adapter

1. Create `adapters/<name>route` as a module of its own. It depends on the framework and on
   nothing else, also not on GoHardenX.
2. Copy `patterns.go` and `common_test.go` from another adapter, and `problems.go` if you need
   it. Change only the package name. A test compares them.
3. Write `func Routes(…) ([]string, error)`. **A route that cannot be translated is an error,
   never silence.** If you read private fields, an unknown version is an error too.
4. The tests send real requests to each route, also to random ones.
5. Create `examples/<name>` with a login, an object that has an owner, a page for
   administrators and a faulty version.
6. Add the framework to the tables in the [README](README.md) and in
   [docs/frameworks.md](docs/frameworks.md), with its limits.

## Before the pull request

```sh
tools/lint.sh          # needs golangci-lint 2.16
tools/test.sh          # every module, with the race detector
tools/try-modules.sh   # the modules as a user gets them
```

Each takes a directory, such as `tools/test.sh adapters/chiroute`, except the last one.

## Licence

By sending a contribution, you license it under the [Apache License 2.0](LICENSE), as its
section 5 says. Only send what you may send. Do not copy code from a project with another
licence.
