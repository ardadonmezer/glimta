#!/usr/bin/env bash
# verify_repo.sh - check a tree built by build_repo.sh, with the public key only.
#
# Usage:
#   REPO_URL=https://packages.example.org verify_repo.sh TREE FINGERPRINT
#
#   TREE         the directory holding apt/ and rpm/
#   FINGERPRINT  the PRIMARY key fingerprint the tree must be signed with
#   REPO_URL     the address glimta.repo must point at
#
# The public key is taken from the tree itself and imported into an empty,
# temporary keyring; no secret key is needed or read. Every check runs, and
# every failure is listed, before the exit:
#   - apt/glimta.asc and rpm/RPM-GPG-KEY-glimta hold the same key, public
#     only, whose primary fingerprint is FINGERPRINT;
#   - InRelease and Release.gpg are good signatures by that key, and the text
#     InRelease signs is Release;
#   - every file Release lists has its size and SHA256; every .deb a Packages
#     index lists is in the pool with its size and SHA256;
#   - repomd.xml.asc is a good signature by that key; every file repomd.xml
#     lists has its SHA256; every rpm primary lists is in packages/ with its
#     SHA256, and nothing else is there;
#   - every rpm carries a signature that verifies against that key (rpmkeys
#     with a temporary rpm database holding the key and nothing else);
#   - glimta.repo points baseurl and gpgkey at REPO_URL.
#
# Exit status: 0 all checks passed, 1 a check failed, 2 usage error.
#
# Tools: gpg, rpm (rpmkeys, rpmdb), python3, sha256sum, gzip.

set -euo pipefail

usage() {
    sed -n '2,/^$/s/^# \{0,1\}//p' "$0" >&2
    exit 2
}

[ $# -eq 2 ] || usage
TREE=${1%/}
WANT=$(printf '%s' "$2" | tr -d ' ' | tr '[:lower:]' '[:upper:]')
REPO_URL=${REPO_URL:-}
REPO_URL=${REPO_URL%/}
SUITE=${SUITE:-stable}
[[ $WANT =~ ^[0-9A-F]{40}$ ]] || { echo "verify_repo: FINGERPRINT must be 40 hex digits" >&2; exit 2; }
[ -n "$REPO_URL" ] || { echo "verify_repo: REPO_URL is not set" >&2; exit 2; }
[ -d "$TREE/apt" ] && [ -d "$TREE/rpm" ] || { echo "verify_repo: $TREE has no apt/ and rpm/" >&2; exit 2; }

APT=$TREE/apt
DIST=$APT/dists/$SUITE
RPM=$TREE/rpm

WORK=$(mktemp -d)
cleanup() {
    gpgconf --homedir "$WORK/gnupg" --kill all >/dev/null 2>&1 || true
    rm -rf "$WORK"
}
trap cleanup EXIT
export GNUPGHOME=$WORK/gnupg
install -d -m 0700 "$GNUPGHOME"

FAILED=0
bad() { echo "FAIL: $*"; FAILED=$((FAILED + 1)); }
ok() { echo "ok:   $*"; }

# --- the key ---------------------------------------------------------------

# "pub/sec fingerprint" and "sub/ssb fingerprint" lines of a key file.
key_records() {
    gpg --batch --with-colons --show-keys "$1" 2>/dev/null \
        | awk -F: '/^(pub|sec|sub|ssb):/ {t=$1} /^fpr:/ && t {print t, $10; t=""}'
}

for f in "$APT/glimta.asc" "$RPM/RPM-GPG-KEY-glimta"; do
    [ -s "$f" ] || bad "missing key file ${f#"$TREE"/}"
done
APT_KEY=$(key_records "$APT/glimta.asc" || true)
RPM_KEY=$(key_records "$RPM/RPM-GPG-KEY-glimta" || true)
if [ -z "$APT_KEY" ]; then
    bad "apt/glimta.asc holds no readable key"
elif [ "$APT_KEY" != "$RPM_KEY" ]; then
    bad "apt/glimta.asc and rpm/RPM-GPG-KEY-glimta hold different keys"
else
    ok "apt/glimta.asc and rpm/RPM-GPG-KEY-glimta hold the same key"
fi
if grep -Eq '^(sec|ssb) ' <<<"$APT_KEY$RPM_KEY"; then
    bad "a published key file contains secret key material"
fi
PRIMARIES=$(awk '$1 == "pub" {print $2}' <<<"$APT_KEY")
if [ "$PRIMARIES" = "$WANT" ]; then
    ok "primary key $WANT"
else
    bad "primary key(s) in apt/glimta.asc: ${PRIMARIES:-none}; expected $WANT"
fi
gpg --batch --quiet --import "$APT/glimta.asc" >/dev/null 2>&1 || bad "gpg could not import apt/glimta.asc"

# A good signature whose primary key is WANT. gpg's VALIDSIG status line ends
# with the primary key fingerprint; GOODSIG alone would accept any key in the
# keyring, and BADSIG/ERRSIG must not appear at all.
good_signature() {
    local status
    status=$(gpg --batch --status-fd 1 --verify "$@" 2>/dev/null) || return 1
    grep -q '^\[GNUPG:\] GOODSIG ' <<<"$status" || return 1
    ! grep -Eq '^\[GNUPG:\] (BADSIG|ERRSIG|EXPKEYSIG|REVKEYSIG) ' <<<"$status" || return 1
    awk -v want="$WANT" '$2 == "VALIDSIG" && $NF == want {found=1} END {exit !found}' <<<"$status"
}

# --- apt -------------------------------------------------------------------

for f in InRelease Release Release.gpg; do
    [ -f "$DIST/$f" ] || bad "missing apt/dists/$SUITE/$f"
done
if good_signature "$DIST/InRelease"; then ok "InRelease signature"; else bad "InRelease is not a good signature by $WANT"; fi
if good_signature "$DIST/Release.gpg" "$DIST/Release"; then ok "Release.gpg signature"; else bad "Release.gpg is not a good signature of Release by $WANT"; fi
if cmp -s <(gpg --batch --decrypt "$DIST/InRelease" 2>/dev/null) "$DIST/Release"; then
    ok "InRelease signs the text of Release"
else
    bad "the text InRelease signs is not Release"
fi

# The parsing is done by one short Python program per format; it prints one
# "FAIL: ..." line per problem and a last "count ..." line.
PY=$(command -v python3) || { bad "python3 is needed to read the indices"; PY=false; }

"$PY" -I - "$DIST" "$APT" <<'PYEOF' || FAILED=$((FAILED + 1))
import gzip, hashlib, os, sys
dist, root = sys.argv[1], sys.argv[2]
fails = []
def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()
release = open(os.path.join(dist, "Release"), encoding="utf-8").read().splitlines()
listed, section = [], None
for line in release:
    if not line.startswith(" "):
        section = line.split(":", 1)[0]
        continue
    if section == "SHA256":
        digest, size, name = line.split()
        listed.append(name)
        path = os.path.join(dist, name)
        if not os.path.isfile(path):
            fails.append(f"Release lists {name}, which is missing")
        elif os.path.getsize(path) != int(size) or sha(path) != digest:
            fails.append(f"{name} does not match its size and SHA256 in Release")
if not listed:
    fails.append("Release has no SHA256 list")
debs, versions = 0, set()
for name in listed:
    if not name.endswith("/Packages"):
        continue
    path = os.path.join(dist, name)
    if not os.path.isfile(path):
        continue
    raw = open(path, "rb").read()
    if os.path.isfile(path + ".gz") and gzip.open(path + ".gz").read() != raw:
        fails.append(f"{name}.gz is not {name} compressed")
    for stanza in raw.decode("utf-8").split("\n\n"):
        fields = dict(l.split(": ", 1) for l in stanza.splitlines() if ": " in l and not l.startswith(" "))
        if not fields:
            continue
        debs += 1
        versions.add(fields.get("Version"))
        rel = fields.get("Filename", "")
        deb = os.path.join(root, rel)
        if not rel.startswith("pool/") or not os.path.isfile(deb):
            fails.append(f"{name} lists {rel or 'a package without Filename'}, which is not in the pool")
        elif os.path.getsize(deb) != int(fields.get("Size", -1)) or sha(deb) != fields.get("SHA256"):
            fails.append(f"{rel} does not match its Size and SHA256 in {name}")
pool = sum(len([f for f in fs if f.endswith(".deb")]) for _, _, fs in os.walk(os.path.join(root, "pool")))
if debs == 0:
    fails.append("no package in any Packages index")
if pool != debs:
    fails.append(f"the pool holds {pool} .deb files, the indices list {debs}")
for f in fails:
    print("FAIL:", f)
print(f"count apt {len(listed)} indexed files, {debs} .deb, versions {' '.join(sorted(v for v in versions if v))}")
sys.exit(1 if fails else 0)
PYEOF

# --- rpm -------------------------------------------------------------------

for f in repodata/repomd.xml repodata/repomd.xml.asc glimta.repo; do
    [ -f "$RPM/$f" ] || bad "missing rpm/$f"
done
if good_signature "$RPM/repodata/repomd.xml.asc" "$RPM/repodata/repomd.xml"; then
    ok "repomd.xml.asc signature"
else
    bad "repomd.xml.asc is not a good signature of repomd.xml by $WANT"
fi

"$PY" -I - "$RPM" <<'PYEOF' || FAILED=$((FAILED + 1))
import bz2, gzip, hashlib, lzma, os, sys
import xml.etree.ElementTree as ET
root = sys.argv[1]
fails = []
NS = {"r": "http://linux.duke.edu/metadata/repo", "c": "http://linux.duke.edu/metadata/common"}
def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()
def opener(path):
    for suffix, op in ((".gz", gzip.open), (".bz2", bz2.open), (".xz", lzma.open)):
        if path.endswith(suffix):
            return op(path)
    if path.endswith(".zst"):
        raise SystemExit(f"FAIL: {path} is zstd, which this check cannot read; build with gz")
    return open(path, "rb")
repomd = ET.parse(os.path.join(root, "repodata", "repomd.xml")).getroot()
primary = None
for data in repomd.findall("r:data", NS):
    href = data.find("r:location", NS).get("href")
    checksum = data.find("r:checksum", NS)
    path = os.path.join(root, href)
    if checksum.get("type") != "sha256":
        fails.append(f"repomd.xml gives {href} a {checksum.get('type')} checksum, not sha256")
    elif not os.path.isfile(path):
        fails.append(f"repomd.xml lists {href}, which is missing")
    elif sha(path) != checksum.text:
        fails.append(f"{href} does not match its sha256 in repomd.xml")
    elif data.get("type") == "primary":
        primary = path
listed = set()
if primary is None:
    fails.append("no readable primary metadata")
else:
    with opener(primary) as f:
        for pkg in ET.parse(f).getroot().findall("c:package", NS):
            href = pkg.find("c:location", NS).get("href")
            checksum = pkg.find("c:checksum", NS)
            path = os.path.join(root, href)
            listed.add(href)
            if not href.startswith("packages/") or not os.path.isfile(path):
                fails.append(f"primary lists {href}, which is not in packages/")
            elif checksum.get("type") != "sha256" or sha(path) != checksum.text:
                fails.append(f"{href} does not match its sha256 in primary")
present = {"packages/" + f for f in os.listdir(os.path.join(root, "packages")) if f.endswith(".rpm")}
for extra in sorted(present - listed):
    fails.append(f"{extra} is in packages/ but not in the metadata")
if not listed:
    fails.append("primary lists no package")
for f in fails:
    print("FAIL:", f)
print(f"count rpm {len(listed)} .rpm")
sys.exit(1 if fails else 0)
PYEOF

# rpmkeys says "digests OK" and exits 0 for an UNSIGNED package; only
# "digests signatures OK" means a signature was checked, against the one key
# in this database.
RPMDB=$WORK/rpmdb
mkdir -p "$RPMDB"
if rpmkeys --dbpath "$RPMDB" --import "$RPM/RPM-GPG-KEY-glimta" 2>/dev/null; then
    rpms=0
    for f in "$RPM"/packages/*.rpm; do
        [ -e "$f" ] || continue
        rpms=$((rpms + 1))
        out=$(rpmkeys --dbpath "$RPMDB" --checksig "$f" 2>&1) || true
        [ "$out" = "$f: digests signatures OK" ] || bad "${f#"$TREE"/}: ${out#"$f": }"
    done
    ok "$rpms rpm signatures checked against the key"
else
    bad "rpmkeys could not import rpm/RPM-GPG-KEY-glimta"
fi

# --- glimta.repo -----------------------------------------------------------

repo_value() { sed -n "s/^$1=//p" "$RPM/glimta.repo" 2>/dev/null; }
[ "$(repo_value baseurl)" = "$REPO_URL/rpm" ] || bad "glimta.repo: baseurl is not $REPO_URL/rpm"
[ "$(repo_value gpgkey)" = "$REPO_URL/rpm/RPM-GPG-KEY-glimta" ] || bad "glimta.repo: gpgkey is not $REPO_URL/rpm/RPM-GPG-KEY-glimta"
[ "$(repo_value gpgcheck)" = 1 ] && [ "$(repo_value repo_gpgcheck)" = 1 ] || bad "glimta.repo: gpgcheck and repo_gpgcheck must both be 1"

# --- summary ---------------------------------------------------------------

if [ "$FAILED" -ne 0 ]; then
    echo "verify_repo: $FAILED check(s) FAILED"
    exit 1
fi
echo "verify_repo: all checks passed; key $WANT; served from $REPO_URL"
