# Measurement on GoBreakX

[GoBreakX](https://github.com/synt0x-lab/gobreakx-vulnerable-go-web-app) is a web application that is insecure on
purpose, with a secure twin and a list of its cases. This directory runs GoHardenX against both released images.

**The same authors wrote both programs, knew the cases, and used them to develop GoHardenX. So this
shows whether something got worse from one version to the next. It is not independent
evidence of what GoHardenX finds elsewhere.**

```sh
go test -tags measure -count=1 -v ./measure/gobreakx          # compare with the stored result
go test -tags measure -count=1 -v ./measure/gobreakx -write   # store one under a new name
```

It needs Docker. The images are named by digest. Only a forwarder is published, on
127.0.0.1, and the application has no internet access. Containers and networks have names
of their own and are removed afterwards. A plain `go test ./...` starts none of them. `-write`
never replaces a result that is there.

## Result for GoBreakX 0.1.7

Measured on 2026-12-30 with the source code of GoHardenX v0.7.0.

| Case | Attack | What the Spec has for it, besides rules, objects and requests | Vulnerable image | Secure image |
|---|---|---|---|---|
| VA-IDOR-01, any user can read any ticket | GHX-ACCESS-04 | nothing | found | held |
| VA-MISC-01, runtime profiles are public | GHX-RULE-01 | nothing, but see below | found | held |
| VA-MISC-02, session cookie without HttpOnly and Secure | GHX-COOKIE-01 and -03 | nothing | found | held |
| VA-CSRF-01, a GET link cancels tickets | GHX-CSRF-03 | nothing | found | held |
| VA-INTEG-01, unsigned payment notifications | GHX-ACCESS-01 and -02 | the ID of a fresh ticket in the body of the request | found | held |
| VA-CORS-01, the API lets every origin read | GHX-CORS-01 | nothing | found, on 11 routes | held |
| VA-AUTH-01, the login tells which accounts exist | GHX-LOGIN-02 | the two fields of the form | found | held |
| VA-AUTH-02, the login keeps a known session ID | GHX-LOGIN-01 | the route of the form | found | held |
| VA-EXC-01, a draft opens with a broken code | GHX-LINK-01 | the page and its code | found | held |
| VA-MASS-01, a user makes themselves an administrator | GHX-MASS-01 | the field `platformAdmin`, from the source of the case | found, **does not count** | held |

The first five are the cases that GoHardenX was made for. "Held" means that the attack finds nothing. The page of a
draft needs a second rule for `GHX-LINK-01`, so it has a Spec of its own.

| The whole run | Vulnerable image | Secure image |
|---|---|---|
| all routes | 11 broken, 2 inconclusive, 677 checks held | 0 broken, 1 inconclusive, 699 checks held |
| the page of a draft | 1 broken, 0 inconclusive, 42 checks held | 0 broken, 0 inconclusive, 74 checks held |

## What this does not show

- **We knew all of these cases.** So a finding shows that an attack works. It does not show that it would find a hole that
  nobody knows.
- **VA-MASS-01 is no evidence** that GoHardenX finds such a case: the test names the field.
- **VA-MISC-01 depends on the list of routes.** It was read from the source of each image, as an application hands over
  its own list. With an address alone, nobody would notice the route.
- **False alarms on traps.** A trap is safe code that looks insecure. GoBreakX has 13, and GoHardenX can judge none of them:
  four have no route, and the other nine are about things that it does not attack, such as SQL, races or the algorithm of a
  token. [traps.json](traps.json) says why for each. If an attack reports a trap, the measurement fails.
- **The other 30 cases are out of scope.** [expected.json](expected.json) says why for each. One of them is VA-EXC-03, a body
  without a limit: `GHX-BODY-01` needs `attack.Handler`, and the images run behind a network.
- **Three attacks cannot be measured.** `GHX-SESSION-02`: an account of GoBreakX cannot be disabled. `GHX-SESSION-04`:
  nobody who is signed in can change their password. `GHX-LINK-02` in the vulnerable image: every user already gets in with
  another wrong code, so it does not run.
- **The attacks that are new in v0.6 do not run in this measurement.** `GHX-SLOW-01` to `04` need `attack.Server`, and the
  images run behind a network. `GHX-HOST-01` needs `Spec.Hosts`. With it, both images are reported, because they
  answer for every name.

## The secure image

Nothing is broken there. One route cannot be judged: `POST …/reports` answers 202 without a text, and the report is made
later. This is a limit of GoHardenX. In a real project, the route needs an exception.

In the secure image of 0.1.6, `GHX-CACHE-01` was reported on 12 routes. That was no false alarm: the answers had
personal data, and no `Cache-Control`. GoBreakX 0.1.7 repaired it.

## The files

- [results](results) has the full results, also those of earlier versions and images. The last ones for 0.1.7 are
  [gobreakx-0.1.7.json](results/gobreakx-0.1.7.json), [-v0.2](results/gobreakx-0.1.7-v0.2.json) for the attacks that were
  new in v0.2, and [-v0.3](results/gobreakx-0.1.7-v0.3.json) for those of v0.3. They are measured again for a release. The
  files that end in `-first` or `-second` are from the first runs, and were not changed.
- [expected.json](expected.json), [expected-0.2.json](expected-0.2.json) and [expected-0.3.json](expected-0.3.json) say what we
  expected. Each was written before the first run of the attacks it is about, and was not changed.
- [expected-0.7.json](expected-0.7.json) says what v0.7 should change, and was written before its first run. It has no new
  attack, but the visitor in VA-INTEG-01 has a finding of their own now. So there is one more, for the same hole.
