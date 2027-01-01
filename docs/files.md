# The two files of a test

Both are optional, with one exception: a test of an application with `guard.WithRules` needs the snapshot. Each is
a JSON file next to your test that you commit.

| Field of `Spec` | The file says | The test fails if |
|---|---|---|
| `Snapshot: "testdata/permissions.json"` | what each user can do on each route | anything of that changes |
| `Baseline: "testdata/baseline.json"` | what GoHardenX found already when you began | it finds something else |

A normal run only reads them. To write one, run the line that the report shows, for example:

```sh
GOHARDENX_UPDATE=snapshot go test -run '^TestSecurity$' .
GOHARDENX_UPDATE=baseline go test -run '^TestSecurity$' .
```

The line is for a shell such as bash, zsh or fish, in the folder of the test. In PowerShell, set
`$env:GOHARDENX_UPDATE` first and remove it afterwards.

- **A run that wrote a file always fails.** Read the difference with `git diff`, commit it, and
  run the test again without the variable.
- In CI, the variable is an error. CI is where the variable `CI` is set and is not empty, `0`,
  `false` or `no`. If your CI does not set it, a run that wrote something still fails there.
- Use a file for one `Spec` only. `Run` and `Prove` may share one if their complete application
  is the same.
- **If both files change, update the baseline first and then the snapshot.** The snapshot is only
  written when nothing else is wrong. This happens each time you repair a finding that the
  baseline has.

## The snapshot: who can do what

A rule and the code can become wrong together. Somebody opens the notes for administrators and
changes the rule too: the test stays green. With a snapshot, it fails:

```text
INCONCLUSIVE  GET /notes/{id}: the permissions differ from the snapshot
  reason:   if this is wanted, run GOHARDENX_UPDATE=snapshot go test -run '^TestWiderRule$' . and commit the change

	! root (admin), of another user: refused -> allowed
	- root (admin), own: allowed
	+ rule: role admin
```

`own` is missing afterwards because an administrator now gets in with any note, so GoHardenX no
longer tries one of their own.

If it is wanted, the commit shows the same lines, and a reviewer sees them.
[This is the file](../examples/start/testdata/permissions.json) of the example.

- **Read it line by line the first time.** What is wrong in it stays unnoticed. This matters most with
  `guard.WithRules`: there, the application and the test have the same rules, so no attack notices a wrong one.
- **With many users, look at the change with `git diff -U25`.** Otherwise, the name of the route can be outside of the
  lines that Git shows, and the next route is easily taken for it.
- It has one line for each user on each route. The same application always gives the same file.
- Routes in `LeftOut`, checks in `NotChecked` and accepted findings are in it too. A finding that
  you accept shows as `BROKEN: gets in`.
- With package `guard`, it can have three more parts. A file without them stays valid, and does not change.
  - `switched_off_in_guard` lists each defence in `Off`, with its reason.
  - `trusted_origins_in_guard` lists the other sites in `TrustedOrigins`.
  - `rules_not_checked` lists the rule of each route that is in `LeftOut` and has one. No attack checked it.
- It is about who gets in. Headers, cookies and requests from other sites are not in it, and neither are
  the attacks on logins.

## The baseline: start with an old application

An old application may have more findings than you can repair today. With a baseline, the test is
green with these, and fails for each new one. The report still counts them:

```text
gohardenx: 0 broken, 0 inconclusive, 38 checks held, 2 accepted by the baseline
```

- **It can only get shorter.** An update removes what was repaired. It never adds a finding.
- **It is valid for a year at most**, until the date in the file. The last day is in UTC. After
  that, it accepts nothing. An expired file cannot be updated.
- A finding that is not found any more fails the test until you update the file. Otherwise it
  could come back, and nobody would notice.
- It has the ID of the attack, the route and the users. If one more user gets in, that is a new
  finding, and the report says whom the file has.
- **It also has what exactly succeeded,** in the field `what`, if the attack can succeed in several ways:

  ```json
  {"finding": "GHX-MASS-01", "route": "POST /profile", "actors": ["anna"], "what": ["the field newsletter"]}
  ```

  If the request can later also store `admin`, that is a new finding. If somebody could see an object
  and can now change it, that is one too. If less succeeds than before, the test fails until you update the file.
- **New attacks can begin to run,** with a new version of GoHardenX, or because you set `Hosts`, `Sessions`, `Races`, `Log`,
  `AccountIn` or `access.Link`, or give the test an `attack.Server`. The test then fails once and asks for an update. That update accepts what these attacks find,
  and the date stays. It is also needed if they find nothing, so that they cannot be used to accept
  something later.
- **It does not accept more from an attack that the file knows already,** also if the attack looks at more than
  before. Repair it, use an Exception, or delete the file and create it again.
- For a single finding with a reason, use an [Exception](../README.md#accept-a-finding-for-some-time).
  It counts more than the baseline. The baseline does not accept the finding of an Exception that
  has expired.
- For `Prove` and `ProveRoutes`, an accepted finding is no proof that a defence is guarded.

### A file of v0.2.0

It does not say what exactly succeeded. For attacks that can succeed in several ways, the test fails once
with "the baseline does not say what exactly it accepts". **Look at each line before you update the
file.** The lines show what succeeds now, and nobody can say whether that was the same when the file was made.
The update adds `what`, and the date stays.

`GHX-ACCESS-07` is now also tried under a rule without an owner. The file knows its ID, so an update does not
accept what it finds there. If existence is no secret, add `RevealsExistence` to the rule.

### Files from before v0.7.0

A visitor without a login who gets in is always `GHX-ACCESS-01` since v0.7.0. Before, the visitor could be in the finding of
the others, such as `GHX-ACCESS-02`.

- **The baseline stays valid.** What it accepted for the visitor on a route stays accepted there, and the next update
  writes it with the new ID.
- **The snapshot needs one update** if it has an accepted finding for a visitor. The test says that the new version is why.

## Limits

- **If you remove a setting, its attack does not run any more.** Without `Hosts`, `Races`, `Log`, `Disable`, `TakeRole` or `Extra`, for example,
  the test can stay green, and neither file changes, unless the baseline has a finding of that attack. Only the
  lists in the report show it.
- For `GHX-LINK-01`, the baseline has the users and the wrong codes, but not which user got in with which code. If
  another user in the entry later gets in with a code in the entry, nobody notices. An Exception has the same limit.
- **If you rename a user in `Actors`, or add one, the baseline does not know that user.** The
  findings of that user are new, and an update cannot add them. Delete the file and create it
  again. It is then valid for another year. Nothing stops somebody from doing that to get more
  time, but the commit shows the new dates.
- Anybody who can commit can also edit the files by hand. The commit shows that as well.
- `go test` can answer from its cache, and does not notice there that a date has passed. The same
  is true for an Exception. In CI, use `go test -count=1`.
- The names of your users, roles, routes, fields and session cookies are in the files, and the reasons that you write. Use no real e-mail address
  as the `Name` of an actor. Credentials, IDs, answers and texts such as `Sees` are not in them.
- If somebody stops a run while it writes, the old file stays as it was. A file `.gohardenx-…`
  can be left next to it. Delete it.
- After a merge, the file can be valid and still not be what was measured. The next run says so.
