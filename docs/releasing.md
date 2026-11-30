# Releasing

How a version of Omamori reaches users: the tag, the archives, the install script and Homebrew.

## One-time setup for Homebrew

1. Create a public GitHub repository named exactly `homebrew-tap` under the same account. It may be empty.
2. Create a fine-grained personal access token that can write the contents of that one repository only.
3. In the Omamori repository, add it as the Actions secret `HOMEBREW_TAP_TOKEN`
   (Settings → Secrets and variables → Actions).

Without the secret the release still works; the workflow says it skipped the tap.

## For each version

1. Add a `## [x.y.z] - date` section to `CHANGELOG.md` and update the version in `README.md`.
2. Commit, push to `main`, and wait for CI to pass.
3. Tag and push: `git tag -a vX.Y.Z -m "Omamori vX.Y.Z" && git push origin vX.Y.Z`.

The tag calls the same CI gate used for pull requests. It builds four archives with
[`scripts/release.sh`](../scripts/release.sh), then installs the shared artifacts on the Linux and
macOS test runners and exercises native collection. Both runners also check Go races, known reachable
Go vulnerabilities, the dashboard and installer behavior. The publish job rechecks the checksums and uploads those exact archives
after both runners pass. The Homebrew formula uses the same `checksums.txt`.

Before advertising a release, verify that the public download and the Homebrew formula both
resolve to that version. The native collector is a per-host SIEM. The [capability guide](toolkit.md)
describes which workflows use integrations and where coverage ends.

## If the tap step fails

The release is published before the tap is updated, so a failure there (most often a token that can read
the tap but not write to it: `403 Permission … denied`) leaves a good release and an old formula.

1. Give the token **Contents: Read and write** on `homebrew-tap`, and update the secret.
2. Run `gh workflow run tap.yml -f tag=vX.Y.Z`. It downloads the `checksums.txt` of the published release
   and updates the tap; it builds and publishes nothing.

Do not re-run the release workflow for this: a re-run runs the whole job again, and the publish step stops
because the release exists.

## What users run

| Way | Command | Where it comes from |
|---|---|---|
| Homebrew | `brew install kenzietann/tap/omamori` | the tap formula |
| Script | `curl -fsSL https://raw.githubusercontent.com/kenzietann/omamori/main/install.sh \| sh` | the release archive, sha256 checked |
| Go | `go install github.com/kenzietann/omamori/cmd/omamori@latest` | the Go module proxy, built from the tag |

The Go way needs a public repository and the module path `github.com/kenzietann/omamori`. The packages are
under `internal/`, so Omamori can be installed this way but not imported as a library.

## Not done yet

- npm / `npx`: needs a wrapper package that brings the binary. Two ways: one package per system (no install script runs), or one package that downloads the archive after install.
- Homebrew core (plain `brew install omamori`): needs a well-known project; the tap comes first.
- Signing and notarizing the macOS binary.
