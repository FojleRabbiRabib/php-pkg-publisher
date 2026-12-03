# PHP Package Publisher

The platform for one signed APT and RPM repository for PHP extensions.

Product repositories build, rpm-sign and release their packages on GitHub. This service
will verify each release, build and sign the merged repository metadata, and redirect every
package download to the GitHub release. It will never serve package bytes, so one repository
and one key give users every product with a single `apt install` or `dnf install`.

## Status

Pre-release. The publisher, webhook receiver, keyring packages, client setup script and the four
manuals are in the repository and tested; the repository is not live yet, and the product list is
empty until the first product ships.

- [Install guide](docs/installation.md): how a client adds the repository and verifies the key.
- [Runbook](docs/runbook.md): configuring the publisher and the day-to-day commands.
- [Security notes](docs/security.md): the trust chain, how to check a package yourself, key
  rotation and the limits.
- [Product repositories](docs/product-repos.md): what a product must publish for its releases to
  be admitted.

## The key fingerprint

This is the fingerprint of the repository's primary key, published here and in the release
notes so that a client can compare it with the one its keyring package installs. The
[install guide](docs/installation.md) shows how, and `setup.sh --fingerprint` stops when the
key differs. Until the repository is live the line below is a placeholder:

```text
<fingerprint published with the key ceremony>
```

## How it will work

1. A product repository publishes a tagged release with its packages, checksums and cosign
   bundles.
2. A GitHub release webhook (plus one reconcile run per day) starts a publisher run.
3. The publisher verifies the cosign bundle against the exact release workflow identity,
   then the checksums and the package signatures, and only then admits the release.
4. It builds the APT and RPM metadata with the standard tools (`apt-ftparchive`,
   `createrepo_c`), signs it, and switches the served tree atomically.
5. `apt` and `dnf` fetch metadata from the repository host and package files from GitHub
   through a redirect.

A failed verification never publishes anything, and one failing product never blocks the
others.

## Layout

| Path | Role |
|---|---|
| `products.yml` | Shipped products only: `repo`, `extension`, `php`, `arch`, `ts` (all required, no defaults), optional `exclude` |
| `publisher/` | The publisher package: the strict loader for `products.yml` and `exclude.yml`, the GitHub release feed client, the release asset cache, the release verifier, the admit stage (per-tag state, retries, quarantine), the run lock, the metadata builder, the signer, the generation publisher, the settings loader, the `run`, `rollback`, `clear-pin`, `requeue` and `status` commands, the alert sender, the failure notifier and the hourly watch |
| `deploy/systemd/` | The systemd units: publisher service, timer and nudge path unit, hourly watch, failure notifier, hourly deploy check |
| `deploy/pkg_deploy.py` | The root script that installs a signed release tag on the host, with rollback and the check |
| `web/` | The webhook receiver (`sync.php`: verifies a GitHub release delivery, touches the nudge file and counts repeated deliveries; `sync-settings.php`: the two paths it uses) and the docroot `.htaccess` template (`docroot.htaccess`: the receiver route, the `.php` block and the 302 to GitHub Releases) |
| `keyring/` | The sources of the two keyring packages, `rabib-archive-keyring` (apt) and `rabib-release` (dnf): a spec template and the Debian copyright file. `tools/build_keyring.py` builds both from a public certificate; the keys are not in this repository |
| `setup.sh` | The client setup script (POSIX sh, run as root): reads the key out of the keyring package and prints its fingerprint before the package is installed (`--fingerprint` stops it when the key differs), then installs the package, writes the apt sources file or the dnf repository file and refreshes the indexes |
| `docs/` | The manuals: install guide, runbook, security notes and the guide for product repositories. Every command block of the install guide is run on a real `apt` or `dnf` by the container layer, and the runbook, the security notes and the product guide are checked against the code they quote |
| `tools/` | Repository tooling: the pin lint (`python tools/lint_pins.py [root]`), the keyring builder (`python tools/build_keyring.py --help`) and the release notes of a tag (`python tools/release_notes.py vX.Y.Z`) |
| `tests/` | Unit tests, and the negative layer (`tests/negative/`: whole passes over throwaway keys and real packages that must fail closed, read back with `gpgv`); and the container layer (`tests/container/`, `pytest -m container`: a real `apt` or `dnf` of each distribution installs, upgrades and follows a rollback, and refuses tampered metadata, and installs the built keyring packages and trusts the key file they install) |

## Development

Python 3.10 on Linux (the publisher is a POSIX service: its checks use file modes and owners, and
it is not supported on Windows). The development tools are pinned with hashes in
`requirements-dev.txt`, which
`pip-compile --generate-hashes --allow-unsafe --strip-extras requirements-dev.in` regenerates:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --require-hashes --no-deps -r requirements-dev.txt
ruff check . && ruff format --check .
mypy
pytest
python tools/lint_pins.py
shellcheck setup.sh
```

Every test has a time limit (120 seconds; 20 minutes for a container test), so a hung test fails
instead of stalling the run.

The container layer is not part of bare `pytest`. It needs a running docker and the nine pinned
images, which containers use without pulling:

```bash
grep -o '[a-z]*@sha256:[0-9a-f]*' tests/container/images.py | xargs -n1 docker pull -q
pytest -m container
```

These checks, plus file-hygiene hooks (YAML and TOML syntax, private-key and large-file
detection, line endings, trailing whitespace), run as git hooks through
[pre-commit](https://pre-commit.com): on commit, and pytest on push. CI runs the same hooks, the
PHP checks (`php -l`, phpcs, phpstan), `shellcheck` and, as separate jobs, the container layer
(one job per image on each of the amd64 and arm64 runners, plus one for the container tests tied
to no image). Every
hook calls a pinned tool from the environment above, so install the hooks with that environment
active (the installed hook records its Python; a distro `pre-commit` is too old for this config)
and activate it again before each commit:

```bash
pre-commit install
pre-commit run --all-files
```

## Licence

Apache-2.0, see `LICENSE`. `NOTICE` must be preserved by anyone redistributing this work.
