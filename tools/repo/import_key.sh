#!/usr/bin/env bash
# import_key.sh - import the signing subkey into an empty keyring and unlock it.
#
# Usage:
#   GNUPGHOME=DIR REPO_SIGNING_SUBKEY=... REPO_SIGNING_PASSPHRASE=... \
#   REPO_KEY_FPR=FINGERPRINT import_key.sh
#
# Every input is an environment variable, so no secret is ever on a command
# line:
#   GNUPGHOME                the keyring to create. It must be set, and must
#                            not exist yet or be empty: this script never
#                            touches a keyring that is already in use.
#   REPO_SIGNING_SUBKEY      the armored export of the signing subkey only
#                            (gpg --armor --export-secret-subkeys SUBKEY_FPR!)
#   REPO_SIGNING_PASSPHRASE  the passphrase of that export
#   REPO_KEY_FPR             the fingerprint of the PRIMARY key the subkey
#                            belongs to
#
# What it does, in order, stopping at the first problem with one line that
# names it:
#   - refuses an empty subkey, an empty passphrase, a fingerprint that is not
#     40 hex digits, and a subkey that is not an armored OpenPGP secret key
#     block;
#   - imports the block, and refuses it unless the primary fingerprint is
#     REPO_KEY_FPR and the primary secret key is absent ("sec#");
#   - presets the passphrase into gpg-agent for every signing subkey, since
#     gpg cannot ask for it in a batch job;
#   - signs a few bytes, without a terminal and with no pinentry to fall back
#     on: gpg-preset-passphrase caches a passphrase without checking it, so
#     a wrong one would otherwise only show later, as a failed signature.
# Afterwards gpg (and build_repo.sh, rpmsign) in this GNUPGHOME sign without
# asking.
#
# A problem is printed as "::error::<message>" on a GitHub runner
# (GITHUB_ACTIONS=true), so the run shows it, and as
# "import_key: <message>" on stderr elsewhere. No message contains the
# subkey or the passphrase.
#
# Exit status: 0 imported and unlocked, 1 refused.
#
# Tools: gpg, gpg-agent, gpg-connect-agent, gpgconf, gpg-preset-passphrase.

set -euo pipefail

fail() {
    if [ "${GITHUB_ACTIONS:-}" = true ]; then
        echo "::error::$*"
    else
        echo "import_key: $*" >&2
    fi
    exit 1
}

SUBKEY=${REPO_SIGNING_SUBKEY:-}
PASSPHRASE=${REPO_SIGNING_PASSPHRASE:-}
REPO_KEY_FPR=${REPO_KEY_FPR:-}

[ -n "$SUBKEY" ] || fail "the REPO_SIGNING_SUBKEY secret is empty"
[ -n "$PASSPHRASE" ] || fail "the REPO_SIGNING_PASSPHRASE secret is empty"
WANT=$(printf '%s' "$REPO_KEY_FPR" | tr -d ' ' | tr '[:lower:]' '[:upper:]')
[[ $WANT =~ ^[0-9A-F]{40}$ ]] || fail "REPO_KEY_FPR is not a 40 digit fingerprint"

[ -n "${GNUPGHOME:-}" ] || fail "GNUPGHOME is not set; point it at a new, empty directory"
if [ -e "$GNUPGHOME" ]; then
    [ -d "$GNUPGHOME" ] && [ -z "$(ls -A "$GNUPGHOME")" ] \
        || fail "GNUPGHOME is not an empty directory; this script only fills a new keyring"
fi
install -d -m 0700 "$GNUPGHOME"
export GNUPGHOME

# What a secret key export looks like. A public key block, a fingerprint,
# a key id or a block cut short before its END line is not one; neither is
# a block that gpg cannot read, or that brings no secret key in.
NOT_A_BLOCK="REPO_SIGNING_SUBKEY is not an armored OpenPGP secret key block; paste the whole output of the export command, from BEGIN to END"
# (Matched in the shell, so the secret goes through no other program.)
NL=$'\n'
[[ $NL$SUBKEY == *"$NL-----BEGIN PGP PRIVATE KEY BLOCK-----"* ]] \
    && [[ $NL$SUBKEY == *"$NL-----END PGP PRIVATE KEY BLOCK-----"* ]] \
    || fail "$NOT_A_BLOCK"
printf '%s\n' "$SUBKEY" | gpg --batch --quiet --import >/dev/null 2>&1 || fail "$NOT_A_BLOCK"
keys=$(gpg --batch --list-secret-keys --with-colons --with-keygrip 2>/dev/null) || fail "$NOT_A_BLOCK"
grep -q '^sec:' <<<"$keys" || fail "$NOT_A_BLOCK"

primary=$(awk -F: '/^sec:/ {s=1; next} s && /^fpr:/ {print $10; exit}' <<<"$keys")
[ "$primary" = "$WANT" ] \
    || fail "REPO_SIGNING_SUBKEY belongs to the key ${primary:-none}, not to REPO_KEY_FPR ${WANT}; export the signing subkey of the repository key"
[ "$(awk -F: '/^sec:/ {print $15; exit}' <<<"$keys")" = "#" ] \
    || fail "REPO_SIGNING_SUBKEY holds the primary secret key; export the signing subkey only (gpg --armor --export-secret-subkeys SUBKEY_FPR!)"

# the keygrip of every signing subkey (ssb with "s" in its usage)
grips=$(awk -F: '/^ssb:/ {s=($12 ~ /s/)} s && /^grp:/ {print $10; s=0}' <<<"$keys")
[ -n "$grips" ] || fail "REPO_SIGNING_SUBKEY holds no secret subkey that can sign"

echo allow-preset-passphrase > "$GNUPGHOME/gpg-agent.conf"
gpg-connect-agent reloadagent /bye >/dev/null 2>&1 || fail "gpg-agent could not be started in GNUPGHOME"
preset="$(gpgconf --list-dirs libexecdir)/gpg-preset-passphrase"
[ -x "$preset" ] || fail "gpg-preset-passphrase is not installed (it comes with gpg-agent)"
for grip in $grips; do
    printf '%s' "$PASSPHRASE" | "$preset" --preset "$grip" >/dev/null 2>&1 \
        || fail "gpg-preset-passphrase failed; gpg-agent did not cache the passphrase"
done

# The same key choice build_repo.sh makes (-u with the primary fingerprint,
# gpg picks the signing subkey). --pinentry-mode error: when the cached
# passphrase does not unlock the subkey, fail here instead of asking.
printf 'import_key probe\n' \
    | gpg --batch --no-tty --pinentry-mode error -u "$WANT" --detach-sign --armor >/dev/null 2>&1 \
    || fail "the signing subkey could not be used: REPO_SIGNING_PASSPHRASE does not unlock it (check for a wrong value or stray whitespace)"

gpg --batch --list-secret-keys --keyid-format long | grep -E '^(sec|ssb)'
echo "import_key: the signing subkey of $WANT is imported and unlocked"
