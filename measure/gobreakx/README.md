# Measurement on gobreakx

gobreakx is a web application that is insecure on purpose, with a secure twin and a list
of its cases. This directory runs gohardenx against both released images.

**The same authors wrote gohardenx and gobreakx, and knew the cases beforehand. So this
shows whether something got worse from one version to the next. It is not independent
evidence of what gohardenx finds elsewhere.**

```sh
go test -tags measure -count=1 -v ./measure/gobreakx          # compare with the stored result
go test -tags measure -count=1 -v ./measure/gobreakx -write   # store one under a new name
```

It needs Docker. The images are named by digest. Only a forwarder is published, on
127.0.0.1, and the application has no internet access. Containers and networks have names
of their own and are removed afterwards. A plain `go test ./...` starts none of them. `-write`
never replaces a result that is there.

## New attacks of v0.2 on gobreakx 0.1.7, 2026-12-25

[expected-0.2.json](expected-0.2.json) was written before these attacks ran for the first time, and
was not changed. Here a finding belongs to a case by the ID of the attack, not by the route.

**With nothing in the Spec for the case:**

| Case | Attack | Expected | Result |
|---|---|---|---|
| VA-CORS-01, the API lets every origin read | GHX-CORS-01 | found | found, on 11 routes |
| VA-CORS-01 | GHX-CORS-02 | unsure | no finding: another check refuses writes from other sites |
| none | GHX-REDIRECT-01, GHX-CACHE-02, GHX-METHOD-01 | no finding | no finding |

**Found because the Spec names it. This is no evidence that gohardenx finds such a case:**

| Case | Attack | What the Spec names | Result |
|---|---|---|---|
| VA-MASS-01, a user makes themselves an administrator | GHX-MASS-01 | the field `platformAdmin` on `PATCH /api/v1/me`, from the source of the case | found |

**Not measurable:** VA-EXC-03, a body without a limit. GHX-BODY-01 counts what the application reads, so it
needs `attack.Handler`, and the images run behind a network.

In the secure image, the new attacks report nothing, also with that field. The older cases are judged
without the new attacks, and their result is the same as below. The full result is
[gobreakx-0.1.7-v0.2.json](results/gobreakx-0.1.7-v0.2.json). The [first
one](results/gobreakx-0.1.7-v0.2-first.json) is from before the last three attacks existed, and
the [second one](results/gobreakx-0.1.7-v0.2-second.json) has the same result as the last.

## Result for gobreakx 0.1.7, 2026-12-25

| | Vulnerable image | Secure image |
|---|---|---|
| Proven, without the new attacks | 6 findings, for 5 of 5 cases | none |
| Cannot be judged | 2 | 1, the route for reports, as below |

The secure twin of 0.1.7 now sends `no-store`, so the weakness that gohardenx found in 0.1.6 is
gone.

**Traps are measured now.** A trap is safe code that looks insecure. [traps.json](traps.json)
has the route of each trap, the weaknesses that it looks like, and the attacks that are about
it. It was written by hand from the files of gobreakx before the run. If an attack reports a
trap, the measurement fails, and the result is stored all the same.

**All 13 traps are "not measurable" today.** Four have no route. The other nine are about
things that gohardenx does not attack yet, such as SQL, races or the algorithm of a token. So
they say nothing about false alarms. The secure image does.

Of the other 48 cases, 35 are out of scope and 13 are traps, as in 0.1.6. Three of the 35 are in the
table above, because the new attacks are about them.

The full result is [gobreakx-0.1.7.json](results/gobreakx-0.1.7.json). The
[first one](results/gobreakx-0.1.7-first.json), from the day before, has the same result.

## Result for gobreakx 0.1.6, 2026-12-23

| Case | Expected | First measurement | Second | Now |
|---|---|---|---|---|
| VA-IDOR-01, any user can read any ticket | found | found | found | found, GHX-ACCESS-04 |
| VA-MISC-01, runtime profiles are public | found | found | found | found, GHX-RULE-01 |
| VA-MISC-02, session cookie without HttpOnly and Secure | found | found | found | found, GHX-COOKIE-01 and -03 |
| VA-CSRF-01, a GET link cancels tickets | found | **missed** | found | found, GHX-CSRF-03 |
| VA-INTEG-01, unsigned payment notifications | missed | missed | missed | found, GHX-ACCESS-02 |

Of the other 48 cases, 35 are out of scope and 13 are traps. No trap was reported.
[expected.json](expected.json) says why for each. It was written before the first run and
was not changed. The full results are in [results](results), the
earlier ones in the files that end in `-first.json` and `-second.json`. All three are from
the same day.

**So 5 of 5 is not what gohardenx found by itself. That was 3 of 5.** The other two were
found after gohardenx was changed, by people who knew the cases.

**VA-MISC-01 depends on the list of routes.** It was read from the source of each image, as
an application hands over its own list. With an address alone, nobody would have noticed
the route.

**VA-CSRF-01 was missed at first, and gohardenx was changed because of it.** The policy of
the application says that every signed-in user may open the link, and in the secure image
that is so. The vulnerable image turns away everybody who did not buy the ticket. gohardenx
gave each user a ticket of somebody else, because the rule does not mention an owner. So
nobody got in, and it never looked whether the link changes something. Now it also tries an
object of the user's own. 
**VA-INTEG-01 was missed twice.** The ID of the ticket is in the body, and a Spec could not
put the ID of a fresh object there. Now it can, and the Spec does so.

The very first run, before the first measurement, did find the case. But the rule in the
Spec was wrong: it let only the buyer in.

## Reports about the secure image

| Report | False alarm? |
|---|---|
| GHX-CACHE-01 on 12 routes | No. These answers have no `Cache-Control`, and they hold e-mail addresses, the secrets of webhooks and, in the backup for administrators, password hashes. A browser may keep them on the disk. |
| `POST …/reports` cannot be judged | This is a limit of gohardenx. The route answers 202 without a text, and the report is made later. In a real project, it needs an exception. |

In the first two measurements, three more routes could not be judged: `GET /api/`, which
answers everybody with 404, and two that need a fresh code in the body.

## How hard it was to describe the application

54 routes, 7 actors and 9 kinds of objects take about 375 lines, and starting the images
another 170. An attack of one image takes about 21 seconds.

- A role belongs to an actor. Here it belongs to a member of an organization. It only
  worked because each user has the same role in every organization made for the test.
- An actor needs a page that shows who they are. The payment provider signs its requests
  and has no account, so it got one.
- Objects can disturb each other. One that resets the password of an account broke the
  login of another route until it got an account of its own.
- There is no report for programs. This one reads the text.

At first, a value of a fresh object could not be in the body, nobody could say that a route
is closed for everybody, and the report did not say why a marker in the address proves
nothing. That was changed because of this measurement.
