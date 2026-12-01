# Release security

How ABA's releases are protected, and what the maintainer has to set up for it. The short version: **the release
key is the most valuable secret ABA has.** Whoever can sign with it can make every PC with automatic updates on run
their code as SYSTEM. Everything here is about making that key hard to use for anyone but the maintainer.

## What protects a release

| Step | What it stops |
|---|---|
| `SHA256SUMS*.txt` signed with the ed25519 release key; the public half is compiled into ABA | a swapped file on GitHub's CDN, a mirror, a TLS-intercepting proxy |
| Versions are in the signed file names; `Newer()` refuses anything not strictly newer | replaying an old signed release, downgrades |
| Every job that can read `ABA_SIGNING_KEY` runs in the `release` environment (Windows, Linux and macOS) | a workflow or job outside the release path reaching the key |
| No default token permissions in `release.yml`; each job asks for what it needs; checkouts don't keep the token | a step (or a compromised dependency) using the token for more than its job |
| Third-party actions pinned by full commit SHA, the tag in a comment (Dependabot keeps them current) | a moved or hijacked tag of an action running with the signing key in its environment |
| Build provenance (SLSA) for every file in each signed checksum list | a binary that wasn't built by `release.yml` from the tagged commit passing unnoticed |
| `security.yml`: govulncheck, CodeQL, OpenSSF Scorecard | known-vulnerable dependencies, common bug classes, supply-chain hygiene slipping |

What none of this stops on its own: someone who can push a `v*` tag **and** get the release jobs to run with
`ABA_SIGNING_KEY`. That is what the GitHub settings below are for.

## GitHub settings the maintainer must make

These live in the repository's settings, not in the code, so a pull request can't make them.

1. **Make `ABA_SIGNING_KEY` an environment secret of `release`**, and delete any repository secret of the same
   name. All three signing jobs now run in the `release` environment; a repository secret is readable by any
   workflow, whatever environment it runs in.
2. **`release` environment → Required reviewers:** the maintainer (and anyone else trusted to ship). A pushed tag
   then waits for an approval before anything is signed. With more than one reviewer, tick *Prevent
   self-review*.
3. **`release` environment → Deployment branches and tags:** *Selected*, tag pattern `v*`.
4. **Rulesets → Tags:** protect `v*` (no deletion, no update, only the maintainer may create).
5. **Branch protection on `main`:** require pull requests and the CI, Security and Installer checks.
6. **Account:** a hardware security key (WebAuthn) as the second factor; no SMS.

Steps 1 to 3 together mean a stolen GitHub token, or a contributor with write access, can push a tag but can't
get it signed.

## Checking a release yourself

```sh
gh release download vX.Y.Z --repo vulnix0x4/a-better-antivirus -p 'ABA-Setup.exe' -p 'SHA256SUMS.txt*'
sha256sum -c --ignore-missing SHA256SUMS.txt
gh attestation verify ABA-Setup.exe --repo vulnix0x4/a-better-antivirus
```

The attestation says which workflow, commit and tag built the file. It doesn't replace the signature check (that
is what ABA itself relies on), but it shows whether a signed file really came out of `release.yml`.
