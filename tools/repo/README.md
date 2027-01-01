# The package repository tools

These four scripts unlock the signing key, then build, check and upload
the signed apt and dnf repository that `README.md` tells users to add. The
workflow `.github/workflows/repo.yml` runs them on a GitHub runner; they run the same
way on any Debian or Ubuntu machine with the tools installed
(`apt-utils createrepo-c rpm gnupg`, plus `python3`, and the AWS CLI for the
upload).

- `import_key.sh` imports the signing subkey into a new, empty keyring
  (`GNUPGHOME`) and unlocks it, so the other scripts sign without asking.
  Its inputs are the environment variables `REPO_SIGNING_SUBKEY`,
  `REPO_SIGNING_PASSPHRASE` and `REPO_KEY_FPR`, never arguments. It ends by
  signing a few bytes, so a passphrase that does not work stops it, not the
  build. The errors it can stop with are listed under "When the import
  stops" below.
- `build_repo.sh --assets DIR --out DIR --key FPR --url URL [--presigned DIR]`
  builds `apt/` and `rpm/` from every `.deb` and `.rpm` under the assets
  directory, signed with the key whose primary fingerprint is `FPR`. The
  repository is rebuilt from scratch on every run; nothing is kept between
  runs except the signed rpm files (see below). The apt side has an index for
  `all`, which lists every package, and an empty one each for `amd64`, `arm64`
  and `i386`; the `i386` one keeps `apt update` quiet on an amd64 machine that
  also has i386 enabled. `APT_ARCHES` changes the list.
- `verify_repo.sh TREE FPR` checks the tree with nothing but the public key
  it carries: the signatures of `InRelease`, `Release.gpg` and
  `repomd.xml.asc`, every checksum in the indices, and the signature of
  every rpm. It lists every failure and exits 1 if there is one. The
  workflow uploads nothing unless it passes.
- `publish_r2.sh TREE` uploads the tree to the Cloudflare bucket through its
  S3 API: packages first, then indices, then the files a client starts from
  (`InRelease`, `repomd.xml`, `repomd.xml.asc`), then the keys and
  `glimta.repo`, and only then deletes what is gone. Unchanged files are not
  uploaded. `--dry-run --remote-list FILE` prints the plan without touching
  the network.

Each script starts with a longer description of its options.

## Settings

The workflow does nothing unless these repository variables are set:

| Variable | Value |
| --- | --- |
| `REPO_URL` | the address the repository is served at |
| `REPO_KEY_FPR` | the primary key fingerprint |
| `R2_ACCOUNT_ID` | the Cloudflare account that holds the bucket |
| `R2_BUCKET` | the bucket name |
| `RELEASES_REPO` | `owner/name` of the repository whose releases are packaged |

and these secrets:

| Secret | Value |
| --- | --- |
| `REPO_SIGNING_SUBKEY` | `gpg --armor --export-secret-subkeys SUBKEY_FPR!`, the signing subkey only |
| `REPO_SIGNING_PASSPHRASE` | the passphrase of that export |
| `R2_ACCESS_KEY_ID` | the S3 access key of an API token for the bucket |
| `R2_SECRET_ACCESS_KEY` | the secret of that token |

The primary key never goes into a secret; the workflow refuses an export
that contains it. The workflow runs after each release (the `repo` job in
`release.yml`) and can be started by hand from the Actions tab.

## When the import stops

The `Import the signing subkey` step stops with one line that names the
problem; neither secret is ever printed.

| Message begins with | Meaning |
| --- | --- |
| `the REPO_SIGNING_SUBKEY secret is empty` | the secret is missing, or was saved empty |
| `the REPO_SIGNING_PASSPHRASE secret is empty` | the same, for the passphrase |
| `REPO_KEY_FPR is not a 40 digit fingerprint` | the variable holds something else; spaces are allowed |
| `REPO_SIGNING_SUBKEY is not an armored OpenPGP secret key block` | the secret holds plain text, a public key block, a fingerprint, or a block cut short; paste the whole export, from its `BEGIN` line to its `END` line |
| `REPO_SIGNING_SUBKEY belongs to the key X, not to REPO_KEY_FPR Y` | the export is from another key |
| `REPO_SIGNING_SUBKEY holds the primary secret key` | it was exported with `--export-secret-keys`; export the signing subkey only, as in the table above |
| `REPO_SIGNING_SUBKEY holds no secret subkey that can sign` | the exported subkey is not a signing (`[S]`) subkey |
| `the signing subkey could not be used` | the passphrase is wrong, often by a space pasted before or after it (a line break at the end is ignored); also shown if the subkey has expired or been revoked |

## Old packages keep their bytes

`rpmsign` puts a time in every signature, so signing the same rpm twice
gives two different files. Because the repository is rebuilt each time, the
workflow first downloads the rpm files the live repository already serves
and `build_repo.sh` reuses each one that is the same package (same
`SHA256HEADER`). Only new packages are signed. A file of the same name with
a different header stops the build.

## When the signing subkey changes

1. Make the new subkey with the primary key, and revoke the old one if it
   was exposed.
2. Replace the two signing secrets with the new subkey and its passphrase.
   `REPO_KEY_FPR` stays the same, because the primary key does not change.
3. Run the workflow by hand with `force_resign` checked. Every rpm is then
   signed again with the new subkey instead of being reused, and the public
   key files in the repository are exported again with the new subkey in
   them.
4. Packages are served with a cache lifetime of a week, and a re-signed rpm
   keeps its file name. Purge the cache for `/rpm/packages/` after this run,
   or clients may get an old file whose checksum no longer matches.
5. apt users download the key file again (the same `curl` line as in the
   install instructions); dnf asks to import the new key the next time it
   needs it.

If the primary key itself changes, the fingerprint changes too: update
`REPO_KEY_FPR`, `packaging/repo/repository.txt` and the fingerprint in
`README.md`, and announce the new fingerprint before the first release
signed with it.
