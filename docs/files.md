# The two files of a test

Both are optional. Each is a JSON file next to your test that you commit.

| Field of `Spec` | The file says | The test fails if |
|---|---|---|
| `Snapshot: "testdata/permissions.json"` | what each user can do on each route | anything of that changes |
| `Baseline: "testdata/baseline.json"` | what gohardenx found already when you began | it finds something else |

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

`own` is missing afterwards because an administrator now gets in with any note, so gohardenx no
longer tries one of their own.

If it is wanted, the commit shows the same lines, and a reviewer sees them.
[This is the file](../examples/start/testdata/permissions.json) of the example.

- **Read it line by line the first time.** What is wrong in it stays unnoticed.
- It has one line for each user on each route. The same application always gives the same file.
- Routes in `LeftOut`, checks in `SkipChecks` and accepted findings are in it too. A finding that
  you accept shows as `BROKEN: gets in`.
- It is about who gets in. Headers, cookies and requests from other sites are not in it.

## The baseline: start with an old application

An old application may have more findings than you can repair today. With a baseline, the test is
green with these, and fails for each new one. The report still counts them:

```text
gohardenx: 0 broken, 0 inconclusive, 25 checks held, 2 accepted by the baseline
```

- **It can only get shorter.** An update removes what was repaired. It never adds a finding.
- **It is valid for a year at most**, until the date in the file. The last day is in UTC. After
  that, it accepts nothing. An expired file cannot be updated.
- A finding that is not found any more fails the test until you update the file. Otherwise it
  could come back, and nobody would notice.
- It has the ID of the attack, the route and the users. If one more user gets in, that is a new
  finding, and the report says whom the file has.
- **A new version of gohardenx can have new attacks.** The test then fails once and asks for an
  update. That update accepts what the new attacks find, and the date stays. It is also needed if
  they find nothing, so that they cannot be used to accept something later.
- For a single finding with a reason, use an [Exception](../README.md#accept-a-finding-for-some-time).
  It counts more than the baseline. The baseline does not accept the finding of an Exception that
  has expired.
- For `Prove` and `ProveRoutes`, an accepted finding is no proof that a defence is guarded.

## Limits

- **If you rename a user in `Actors`, or add one, the baseline does not know that user.** The
  findings of that user are new, and an update cannot add them. Delete the file and create it
  again. It is then valid for another year. Nothing stops somebody from doing that to get more
  time, but the commit shows the new dates.
- Anybody who can commit can also edit the files by hand. The commit shows that as well.
- `go test` can answer from its cache, and does not notice there that a date has passed. The same
  is true for an Exception. In CI, use `go test -count=1`.
- The names of your users, roles, routes and reasons are in the files. Use no real e-mail address
  as the `Name` of an actor. Credentials, IDs, answers and texts such as `Sees` are not in them.
- If somebody stops a run while it writes, the old file stays as it was. A file `.gohardenx-…`
  can be left next to it. Delete it.
- After a merge, the file can be valid and still not be what was measured. The next run says so.
