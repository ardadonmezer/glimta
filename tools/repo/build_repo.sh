#!/usr/bin/env bash
# build_repo.sh - build the signed apt and dnf repositories from release files.
#
# Usage:
#   build_repo.sh --assets DIR --out DIR --key FINGERPRINT --url URL [--presigned DIR]
#
# Every option can also be given in the environment:
#   --assets     ASSETS_DIR     release files; every .deb and .rpm below it, at any
#                               depth, goes into the repositories, all versions side
#                               by side
#   --out        OUT_DIR        receives apt/ and rpm/, both rebuilt from scratch
#   --key        REPO_KEY_FPR   fingerprint of the PRIMARY key. gpg picks the
#                               signing subkey itself. GNUPGHOME must hold the
#                               secret signing subkey, already unlocked (gpg-agent);
#                               nothing here asks for a passphrase.
#   --url        REPO_URL       where the tree will be served, e.g.
#                               https://packages.example.org (written into glimta.repo)
#   --presigned  PRESIGNED_DIR  optional: rpm files signed by an earlier run, see below
#   FORCE_RESIGN=1              ignore PRESIGNED_DIR and sign every rpm again
#   SUITE                       apt suite name (default: stable)
#   APT_ARCHES                  Release "Architectures:" (default: all amd64 arm64 i386)
#
# Output:
#   apt/dists/<suite>/{InRelease,Release,Release.gpg}
#   apt/dists/<suite>/main/binary-<arch>/{Packages,Packages.gz}
#   apt/pool/main/g/glimta/*.deb
#   apt/glimta.asc
#   rpm/packages/*.rpm, rpm/repodata/*, rpm/repodata/repomd.xml.asc
#   rpm/RPM-GPG-KEY-glimta, rpm/glimta.repo
#
# Exit status: 0 built, 1 a build step failed, 2 usage error.
#
# The repository is a pure function of the release files: nothing is carried
# from one run to the next, except the signed rpm copies (PRESIGNED_DIR).
#
# Tools: apt-ftparchive (apt-utils), createrepo_c, rpmsign and rpm, gpg,
# gzip, sha256sum.

set -euo pipefail

usage() {
    sed -n '2,/^$/s/^# \{0,1\}//p' "$0" >&2
    exit 2
}

while [ $# -gt 0 ]; do
    case $1 in
        --assets) ASSETS_DIR=${2:?}; shift 2 ;;
        --out) OUT_DIR=${2:?}; shift 2 ;;
        --key) REPO_KEY_FPR=${2:?}; shift 2 ;;
        --url) REPO_URL=${2:?}; shift 2 ;;
        --presigned) PRESIGNED_DIR=${2:?}; shift 2 ;;
        -h|--help) usage ;;
        *) echo "build_repo: unknown argument: $1" >&2; usage ;;
    esac
done

ASSETS_DIR=${ASSETS_DIR:-}
OUT_DIR=${OUT_DIR:-}
REPO_KEY_FPR=${REPO_KEY_FPR:-}
REPO_URL=${REPO_URL:-}
PRESIGNED_DIR=${PRESIGNED_DIR:-}
FORCE_RESIGN=${FORCE_RESIGN:-0}
SUITE=${SUITE:-stable}
APT_ARCHES=${APT_ARCHES:-all amd64 arm64 i386}
COMPONENT=main

fail() { echo "build_repo: $*" >&2; exit 1; }

[ -n "$ASSETS_DIR" ] && [ -n "$OUT_DIR" ] && [ -n "$REPO_KEY_FPR" ] && [ -n "$REPO_URL" ] || usage
[ -d "$ASSETS_DIR" ] || fail "no such directory: $ASSETS_DIR"

KEY=$(printf '%s' "$REPO_KEY_FPR" | tr -d ' ' | tr '[:lower:]' '[:upper:]')
[[ $KEY =~ ^[0-9A-F]{40}$ ]] || fail "the key must be a 40 digit fingerprint"
[[ $REPO_URL =~ ^https?://[^[:space:]]+$ ]] || fail "REPO_URL must start with http:// or https://"
REPO_URL=${REPO_URL%/}
[[ $SUITE =~ ^[a-z0-9.-]+$ ]] || fail "bad SUITE: $SUITE"
# A Release without "all" in Architectures makes apt skip binary-all, where
# every package of this repository is: apt update succeeds and finds nothing.
[[ " $APT_ARCHES " == *" all "* ]] || fail "APT_ARCHES must contain \"all\""

gpg --batch --list-secret-keys "$KEY" >/dev/null 2>&1 \
    || fail "no secret key for $KEY in the keyring (GNUPGHOME)"

# FORCE_RESIGN=1 is for the first run after the signing subkey changed. The
# copies in PRESIGNED_DIR are signed with the OLD subkey; reusing them would
# keep packages signed by a key that is no longer trusted. With it set, every
# rpm is signed again and gets new bytes under the same file name.
if [ "$FORCE_RESIGN" = 1 ]; then
    [ -z "$PRESIGNED_DIR" ] || echo "build_repo: FORCE_RESIGN=1, ignoring $PRESIGNED_DIR"
    PRESIGNED_DIR=
fi
[ -z "$PRESIGNED_DIR" ] || [ -d "$PRESIGNED_DIR" ] || fail "no such directory: $PRESIGNED_DIR"

case $OUT_DIR in /|.|..) fail "refusing to use $OUT_DIR as the output directory" ;; esac
mkdir -p "$OUT_DIR"

# Copy every file matching $2 under ASSETS_DIR into $3, flat. Two different
# files with one name would be two packages claiming to be the same one.
collect() {
    local kind=$1 pattern=$2 dest=$3 n=0 f name
    while IFS= read -r -d '' f; do
        name=${f##*/}
        if [ -e "$dest/$name" ]; then
            [ "$(sha256sum < "$f")" = "$(sha256sum < "$dest/$name")" ] \
                || fail "two different $kind files are both named $name"
            continue
        fi
        cp "$f" "$dest/$name"
        n=$((n + 1))
    done < <(find "$ASSETS_DIR" -type f -name "$pattern" -print0 | sort -z)
    [ "$n" -gt 0 ] || fail "no $kind files under $ASSETS_DIR"
}

sign_detached() { gpg --batch --yes --digest-algo SHA512 -u "$KEY" --armor --detach-sign -o "$2" "$1"; }

# ---------------------------------------------------------------- apt ------
APT=$OUT_DIR/apt
POOL=pool/$COMPONENT/g/glimta
DIST=$APT/dists/$SUITE
rm -rf "$APT"
mkdir -p "$APT/$POOL"
collect .deb '*.deb' "$APT/$POOL"

for arch in $APT_ARCHES; do
    mkdir -p "$DIST/$COMPONENT/binary-$arch"
done

# The packages are Architecture: all. Their index is binary-all/Packages;
# the other architectures named in Release get an empty one. i386 is there for
# amd64 machines that also have i386 enabled: without its index, every
# apt update on them prints a notice about this repository. Paths in
# Packages are relative to the repository root, hence the cd.
(cd "$APT" && apt-ftparchive packages "$POOL") > "$DIST/$COMPONENT/binary-all/Packages"
for arch in $APT_ARCHES; do
    [ "$arch" = all ] || : > "$DIST/$COMPONENT/binary-$arch/Packages"
done
# -n: no name or time in the gzip header, so equal input gives equal bytes.
find "$DIST" -name Packages -exec gzip -9 -n -k {} \;

# Written outside the tree first, so Release does not list itself.
apt-ftparchive \
    -o APT::FTPArchive::Release::Origin=Glimta \
    -o APT::FTPArchive::Release::Label=Glimta \
    -o APT::FTPArchive::Release::Suite="$SUITE" \
    -o APT::FTPArchive::Release::Codename="$SUITE" \
    -o APT::FTPArchive::Release::Architectures="$APT_ARCHES" \
    -o APT::FTPArchive::Release::Components="$COMPONENT" \
    -o APT::FTPArchive::Release::Description="Glimta packages" \
    release "$DIST" > "$OUT_DIR/.Release.tmp"
mv "$OUT_DIR/.Release.tmp" "$DIST/Release"

# InRelease is what apt reads first; Release.gpg is for older clients.
gpg --batch --yes --digest-algo SHA512 -u "$KEY" --clearsign -o "$DIST/InRelease" "$DIST/Release"
sign_detached "$DIST/Release" "$DIST/Release.gpg"
gpg --batch --armor --export "$KEY" > "$APT/glimta.asc"

# ---------------------------------------------------------------- rpm ------
RPM=$OUT_DIR/rpm
rm -rf "$RPM"
mkdir -p "$RPM/packages"
collect .rpm '*.rpm' "$RPM/packages"

# The signature of an rpm: RSAHEADER holds an RSA one, DSAHEADER an EdDSA
# (or DSA) one. Empty output means rpm could not read the file.
signature_of() {
    rpm -qp --qf '%{RSAHEADER:pgpsig}|%{DSAHEADER:pgpsig}' "$1" 2>/dev/null || true
}
is_signed() {
    case $(signature_of "$1") in ""|"(none)|(none)") return 1 ;; esac
}
header_digest() {
    rpm -qp --qf '%{SHA256HEADER}' "$1" 2>/dev/null || true
}

# Ubuntu's rpm points its %__gpg macro at /usr/bin/gpg2, which Ubuntu does
# not have; name the gpg on PATH instead.
GPG_BIN=$(command -v gpg)
signed=0 reused=0
for f in "$RPM"/packages/*.rpm; do
    name=${f##*/}
    # rpmsign puts a time stamp in the signature, so signing an old package
    # again would change its bytes on every run, and a client holding the
    # previous metadata would see a checksum mismatch. A copy signed by an
    # earlier run is reused when it is the same package: signing adds to the
    # signature header only, so the main header and its SHA256HEADER digest
    # stay the same. Same name with another digest means the release file
    # changed after it was published; that needs a person, not a guess.
    if [ -n "$PRESIGNED_DIR" ] && [ -f "$PRESIGNED_DIR/$name" ]; then
        pre=$PRESIGNED_DIR/$name
        a=$(header_digest "$f")
        b=$(header_digest "$pre")
        [ -n "$a" ] && [ "$a" = "$b" ] || fail "presigned copy is not this package: $name"
        is_signed "$pre" || fail "presigned copy is not signed: $name"
        cp "$pre" "$f"
        reused=$((reused + 1))
        continue
    fi
    rpmsign --addsign \
        --define "__gpg $GPG_BIN" \
        --define "_gpg_name $KEY" \
        --define "_gpg_digest_algo sha512" \
        "$f" >/dev/null
    # rpmsign has been seen to print an error and still exit 0.
    is_signed "$f" || fail "rpmsign left $name unsigned"
    signed=$((signed + 1))
done

# gz for the metadata: every dnf reads it, and so can a plain script.
createrepo_c --quiet --general-compress-type gz "$RPM"
sign_detached "$RPM/repodata/repomd.xml" "$RPM/repodata/repomd.xml.asc"
gpg --batch --armor --export "$KEY" > "$RPM/RPM-GPG-KEY-glimta"

cat > "$RPM/glimta.repo" <<EOF
[glimta]
name=Glimta
baseurl=$REPO_URL/rpm
enabled=1
gpgcheck=1
repo_gpgcheck=1
metadata_expire=6h
gpgkey=$REPO_URL/rpm/RPM-GPG-KEY-glimta
EOF

debs=$(find "$APT/pool" -name '*.deb' | wc -l)
rpms=$(find "$RPM/packages" -name '*.rpm' | wc -l)
echo "build_repo: apt $debs .deb, rpm $rpms .rpm ($signed signed now, $reused reused), key $KEY"
