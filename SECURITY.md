# Security policy

## What is a security issue

Please report these privately:

- **A silent false green:** an attack succeeds, or was not tried, and the report neither fails
  nor says so. The same goes for a route that an adapter loses without an error.
- A cookie, a token, a password or the content of an answer in the output of GoHardenX.
- A way to make `attack.Loopback` send something to another computer.
- A way to add a finding to a baseline without anybody noticing, to keep one longer than its date, or
  to be green in CI with `GOHARDENX_UPDATE`.
- A way to make `attack.WriteStarter`, a snapshot or a baseline replace another file, or write one
  outside the folder of the test. The same goes for `attack.WriteAgentRules` and a file outside the repository.
- A way to make a run that did not judge everything write a complete file with `GOHARDENX_SARIF`.
- A way to run an attack, or to switch off a defence of an application, outside a test.
- A way past package `guard`: a request that reaches a handler although the documentation says that it is refused,
  or a defence that is off without an `Off`.
- A weakness in the release: the published files, their checksums and signatures, or the
  workflows.

What GoHardenX does not attack at all is not a security issue. The [README](README.md) has the
list. If a documented attack misses something and that gives nobody an advantage, or if there
is a false alarm, an [issue](https://github.com/synt0x-lab/gohardenx/issues/new/choose) is fine.
In doubt, report privately.

## Reporting

**Please do not open a public issue for these.** Use GitHub's private vulnerability reporting
on this repository, or write to **synt0xlab@gmail.com**. Include the version, a small
application or a test that shows the problem, and whether you would like to be credited.

Please do not send real passwords, tokens or data of your users.

You will get an answer within 5 working days. The advisory is published with the fix, or after
90 days, and credits you if you wish.

## Use it only on your own application

GoHardenX attacks a handler in your own test, or a server on your own computer. It refuses
other computers. Please do not change that to attack a system that is not yours.

## Check a release

```sh
sha256sum --check SHA256SUMS
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity="https://github.com/synt0x-lab/gohardenx/.github/workflows/release.yml@refs/tags/v0.8.1" \
  --certificate-oidc-issuer=https://token.actions.githubusercontent.com SHA256SUMS
gh attestation verify gohardenx-0.8.1-attacks.json --repo synt0x-lab/gohardenx
```

The modules themselves are checked by `go`, with the public checksum database.

## Supported versions

The latest release. Each adapter has a version of its own, and the latest one counts.
