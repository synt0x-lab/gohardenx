# Measurement on gobreakx

gobreakx is a web application that is insecure on purpose, with a secure twin and a list
of its cases. This directory runs gohardenx against both released images.

**The same authors wrote gohardenx and gobreakx, and knew the cases beforehand. So this
shows whether something got worse from one version to the next. It is not independent
evidence of what gohardenx finds elsewhere.**

```sh
go test -tags measure -count=1 -v ./measure/gobreakx          # compare with the stored result
go test -tags measure -count=1 -v ./measure/gobreakx -write   # store a new one
```

It needs Docker. The images are named by digest. Only a forwarder is published, on
127.0.0.1, and the application has no internet access. Containers and networks have names
of their own and are removed afterwards. A plain `go test ./...` starts none of them.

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
