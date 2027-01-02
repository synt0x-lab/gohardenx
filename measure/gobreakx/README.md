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

## Result for GoBreakX 0.1.8

Measured on 2027-01-01 with the source code of GoHardenX v0.9.1.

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
| VA-RACE-01, the last seat is sold twice | GHX-RACE-01 | a function that creates an event with one seat, and one that counts the tickets | found | held |
| VA-RACE-02, a coupon is used too often | GHX-RACE-01 | the same for a coupon that is good for three | found | held |
| VA-AUDIT-02, logins in the log | GHX-LOG-01 | the log of the container | found | held |
| VA-RACE-03, **a trap:** a check-in that looks like a race, and is none | GHX-RACE-01 | a function that creates a ticket, and one that counts the check-ins | not reported | not reported |

The first five are the cases that GoHardenX was made for. "Held" means that the attack finds nothing. The page of a
draft needs a second rule for `GHX-LINK-01`, so it has a Spec of its own. The races and the log have one each, with only the
routes that they need.

`GHX-HOST-01` has one too, with `GET /api/v1/me` alone. No case is about it. The vulnerable image answers for a foreign
host. The secure one refused all five that were tried, with 421.

| The whole run | Vulnerable image | Secure image |
|---|---|---|
| all routes | 11 broken, 2 inconclusive, 762 checks held | 0 broken, 1 inconclusive, 771 checks held |
| the page of a draft | 1 broken, 0 inconclusive, 42 checks held | 0 broken, 0 inconclusive, 74 checks held |
| foreign hosts, on one route | 2 broken, 0 inconclusive, 9 checks held | 0 broken, 0 inconclusive, 11 checks held |
| races, on two routes | 3 broken, 0 inconclusive, 54 checks held | 0 broken, 0 inconclusive, 51 checks held |
| the log, on one route | 2 broken, 0 inconclusive, 9 checks held | 0 broken, 0 inconclusive, 11 checks held |

In each of the last three lines, one of the findings is `GHX-CORS-01` on `GET /api/v1/me`, as in the first line. The others are
`GHX-HOST-01`, `GHX-RACE-01` for the seat and for the coupon, and `GHX-LOG-01`.

## What this does not show

- **We knew all of these cases.** So a finding shows that an attack works. It does not show that it would find a hole that
  nobody knows.
- **VA-MASS-01 is no evidence** that GoHardenX finds such a case: the test names the field.
- **VA-MISC-01 depends on the list of routes.** It was read from the source of each image, as an application hands over
  its own list. With an address alone, nobody would notice the route.
- **False alarms on traps.** A trap is safe code that looks insecure. GoBreakX has 13, and GoHardenX can judge one of them,
  VA-RACE-03. It did not report it. Of the others, four have no route, and eight are about things that it does not attack, such as
  SQL or the algorithm of a token. [traps.json](traps.json) says why for each. If an attack reports a trap, the measurement fails.
- **A race needs luck.** The requests go over a network here, and two of them must meet. In ten more runs, both were found each time,
  and nothing was reported for the trap or for the secure image. That is no promise for a shorter time between the check and the write.
- **The log was only searched for the session cookie.** That is the only secret that this Spec sends.
- **The other 27 cases are out of scope.** [expected.json](expected.json) says why for each. One of them is VA-EXC-03, a body
  without a limit: `GHX-BODY-01` needs `attack.Handler`, and the images run behind a network.
- **Four attacks are not measured.** `GHX-SESSION-05` needs `Session.Expire`, which no Spec here has. `GHX-SESSION-02`: an
  account of GoBreakX cannot be disabled. `GHX-SESSION-04`: nobody who is signed in can change their password. `GHX-LINK-02` in
  the vulnerable image: every user already gets in with another wrong code, so it does not run.
- **`GHX-SLOW-01` to `04` do not run in this measurement.** They need `attack.Server`, and the images run behind a network.
- **It says nothing about the forms of an address that are new in v0.8.0 and v0.8.1.** With all routes, `GHX-REDIRECT-01`
  sent no foreign address to either image. The only page that redirects always leads to the same place. The tests of
  package `attack` try those forms.
- **An invented session cookie was refused wherever it was tried,** also by writes. In the vulnerable image, it was not tried on
  two routes. On `GET /t/{ticketId}/cancel`, that image answered 404 to every user, because it looks for the ticket among their
  own, and the attack gives them one of somebody else. So a refusal there proves nothing, and the report lists the route as
  inconclusive. `POST /api/v1/payments/notify` already lets in everybody who has no cookie.
- **`GHX-ACCESS-07` made no comparison on the first of these two in the vulnerable image,** for the same reason.
- **A login from before the logout was refused wherever it was tried.** It is that of one user, so it was not tried on ten routes that this
  user may not use. The report lists them.

## The secure image

Nothing is broken there. One route cannot be judged: `POST …/reports` answers 202 without a text, and the report is made
later. This is a limit of GoHardenX. In a real project, the route needs an exception.

In the secure image of 0.1.6, `GHX-CACHE-01` was reported on 12 routes. That was no false alarm: the answers had
personal data, and no `Cache-Control`. GoBreakX 0.1.7 repaired it.

## The files

- [results](results) has the full results, also those of earlier versions and images. The last ones for 0.1.8 are
  [gobreakx-0.1.8.json](results/gobreakx-0.1.8.json), [-v0.2](results/gobreakx-0.1.8-v0.2.json) for the attacks that were
  new in v0.2, [-v0.3](results/gobreakx-0.1.8-v0.3.json) for those of v0.3 and the foreign hosts, and
  [-v0.9](results/gobreakx-0.1.8-v0.9.json) for the races and the log. They are measured
  again for a release, and the ones before are in the release of that version. The files that end in `-first` or `-second`
  are from earlier runs, and were not changed. [-v0.3-second](results/gobreakx-0.1.8-v0.3-second.json) for 0.1.8 is that of v0.8.1.
- [expected.json](expected.json), [expected-0.2.json](expected-0.2.json) and [expected-0.3.json](expected-0.3.json) say what we
  expected. Each was written before the first run of the attacks it is about, and was not changed.
- [expected-0.7.json](expected-0.7.json) says what v0.7 should change, and was written before its first run. It has no new
  attack, but the visitor in VA-INTEG-01 has a finding of their own now. So there is one more, for the same hole.
- [expected-0.8.json](expected-0.8.json) says what v0.8 should find in 0.1.8, and was written before the first run. In that
  run, `GHX-HOST-01` did not run, because of how the measurement was set up. The setup was changed, and the expectation was not.
- [expected-0.8.1.json](expected-0.8.1.json) says that v0.8.1 should find the same as v0.8.0, down to the number of checks. It
  was written before the first run, and was not changed.
- [expected-0.9.json](expected-0.9.json) says what v0.9 should find in the races and the log, and what stays. It was written
  before the first run, and was not changed.
