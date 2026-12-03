# Releasing a product into the repository

What a product repository must publish so that the publisher admits its releases. The publisher
builds nothing: it verifies a release the product made on GitHub, lists its packages in the signed
metadata and redirects each download to the release asset. A release that breaks any rule below
is refused as a whole, and nothing of it is served.

The examples use a product `example-php` whose extension is `example`, declared for PHP `8.3` on
`amd64` and `arm64`, released as `v1.2.3`.

## 1. The product's entry

The operator adds the product to `products.yml`; every field except `exclude` is required and has
no default.

| Field | Rule |
|---|---|
| `repo` | The repository name under the `FojleRabbiRabib` account: lower-case letters, digits, `.`, `_` and `-`, at most 100 characters, starting with a letter or digit, not ending in `.` or `.git`, and without `..`. |
| `extension` | The name inside the package names: a lower-case letter, then up to 31 lower-case letters or digits. |
| `php` | One or more of `"8.3"`, `"8.4"`, `"8.5"`, quoted. |
| `arch` | One or more of `amd64`, `arm64`. |
| `ts` | `[nts]`, a one-item list (a plain `ts: nts` is refused). A product that declares `zts` is skipped: only non-thread-safe builds can be verified today. |
| `exclude` | Optional: tags never to serve (also possible later, without a release, in `exclude.yml`). |

Every declared PHP version and architecture is a cell, and every release must carry all of them.

## 2. Tags

A release is admitted only for a tag of the form `vX.Y.Z` (numbers without leading zeros, such as
`v1.2.3`). The tag decides, not GitHub's pre-release flag.

A tag of the form `vX.Y.Z-<letters><digits>` (such as `v1.2.3-rc1`) is a pre-release. The
publisher lists it but does not admit it: no host serves product pre-releases today. Any other
tag (`1.2.3`, `v1.2`, `v1.2.3-rc.1`) is ignored. To try a build before a final release, install
its packages from the release assets directly.

## 3. Repository settings

- **Release immutability** must be on (Settings, Releases, "Enable release immutability"). The
  publisher refuses a release that GitHub does not mark immutable, and GitHub applies the setting
  to future releases only, so releases published before it was turned on are never admitted.
- **The release workflow** must be the file `.github/workflows/release.yml`, run on the tag's
  ref (normally by the push of the tag). It signs with the workflow's own GitHub identity (keyless signing), so the signature
  names the workflow, the repository and the tag.

## 4. The packages of a release

Each cell needs three packages: one deb and two rpms (the base layout `php-<extension>`, and the
versioned layout `php<NN>-php-<extension>` for side-by-side PHP versions). For `v1.2.3` the names
are exact:

| Cell | deb | rpm, base layout | rpm, versioned layout |
|---|---|---|---|
| php 8.3, amd64 | `php8.3-example_1.2.3-1_amd64.deb` | `php-example-1.2.3-1.php83.x86_64.rpm` | `php83-php-example-1.2.3-1.x86_64.rpm` |
| php 8.3, arm64 | `php8.3-example_1.2.3-1_arm64.deb` | `php-example-1.2.3-1.php83.aarch64.rpm` | `php83-php-example-1.2.3-1.aarch64.rpm` |

The metadata inside each package must match its name exactly:

| Package | Fields that must match |
|---|---|
| deb | `Package: php8.3-example`, `Version: 1.2.3-1`, `Architecture: amd64` |
| rpm, base layout | name `php-example`, version `1.2.3`, release `1.php83`, arch `x86_64`, epoch 0 |
| rpm, versioned layout | name `php83-php-example`, version `1.2.3`, release `1`, arch `x86_64`, epoch 0 |

The deb and rpm revision is always `1`: a packaging fix is a new patch release. Each package is
at most 512 MiB. A release may carry other assets too, but every asset name must start with a
letter or digit and use only letters, digits, `.`, `_` and `-`, at most 128 characters, without
`..`, and no two assets may share a name: one bad name refuses the whole release.

## 5. Signatures and checksums

Make them in this order, so that each one covers the final bytes:

1. **Sign every rpm** with the repository's rpm signing subkey, which the operator provides. The
   signature must be an RSA header signature (SHA-256 or stronger) by a valid signing subkey of
   the pinned rpm key, and `rpmkeys --checksig` must print `digests signatures OK`.
2. **Write `SHA256SUMS`**, in the format `sha256sum` prints: one `<hex>  <name>` line per file
   (two spaces; a leading `./` is allowed), each name once, ending with a newline. It must list
   every package, and every name it lists must be an asset of the release. Each digest must equal
   the `digest` GitHub records for the uploaded asset. It is at most 1 MiB.
3. **Sign every package with cosign** and attach the bundle beside it as `<package>.bundle`
   (`php8.3-example_1.2.3-1_amd64.deb.bundle`), at most 1 MiB each. The publisher checks it
   against the identity
   `https://github.com/FojleRabbiRabib/example-php/.github/workflows/release.yml@refs/tags/v1.2.3`
   and the issuer `https://token.actions.githubusercontent.com`, with the transparency log on.

## 6. Publishing

Create the release as a draft, attach every asset, then publish it. After publication GitHub
locks the assets and the tag, which is what the publisher relies on; a missing or wrong file
cannot be fixed in place, only by a new patch release under a new tag.

## 7. The webhook

A webhook makes the publisher check at once instead of at its daily run. In the repository's
webhook settings:

| Setting | Value |
|---|---|
| Payload URL | `https://pkg.rabib.me/hooks/sync` |
| Content type | `application/json` |
| Secret | The value the operator gives you. |
| Events | Releases only. |

Only the `published` action starts a check; the others are answered and ignored. The webhook
carries no data the publisher uses: it reads the releases from GitHub itself.

## 8. When a release is refused

A refused tag is tried again after 1 hour, 6 hours and then daily. After 5 attempts over 3 days it
is quarantined and the operator is alerted once a day, with the reason, until the tag is excluded
or queued again. One refused tag never blocks other tags or other products, and a tag that was
admitted stays served. Because the release is immutable, the fix is a new release.
