#!/bin/bash
# Build packaging/aur/PKGBUILD for real, on Arch, without an Arch machine.
#
# The development boxes run Ubuntu and Fedora, so the PKGBUILD used to be
# "!!! UNVERIFIED !!!" - written from the .deb and .rpm and a static read of
# every path. This runs it through makepkg inside a throwaway archlinux
# container: build(), check() (the full pytest suite against the installed
# wheel) and package(), then namcap on the result. It is what turned the
# header comment from UNVERIFIED into VERIFIED, and it is meant to be re-run
# whenever the PKGBUILD or the packaged file list changes.
#
# It has two ways to get the source. With a git ref it feeds makepkg a local
# `git archive` tarball, so a tree can be checked before it is released: the
# container copy of the PKGBUILD gets that file as its source=() and SKIP as
# its checksum, and nothing else in it changes. That says nothing about the
# real source=() and sha256sums=(). With --release the PKGBUILD is used as it
# stands: makepkg downloads the release asset and checks it against the
# checksum. The repo file is untouched either way.
#
# Also prints a freshly generated .SRCINFO (from the pristine, un-mutated
# PKGBUILD - never the copy whose source=() this script overrides for the
# local build) to stdout. It is not written to the repo automatically; review
# the diff and copy it into packaging/aur/.SRCINFO by hand.
#
# Usage:  tools/verify-aur-pkgbuild.sh [git-ref | --release]   (default: HEAD)
# Needs:  podman with network access. Nothing else - the container pulls its
#         own toolchain. Override the image with GLIMTA_ARCH_IMAGE if the
#         default is unreachable.
#
# Exit 0 only if makepkg exits 0, check() passes, every expected path is in
# the package (including both privileged helpers and both polkit actions),
# .INSTALL exists and removes the runtime polkit rule, and none of the three
# "scriptlet duplicates a pacman hook" namcap warnings have come back.

set -uo pipefail

ref=${1:-HEAD}
image=${GLIMTA_ARCH_IMAGE:-docker.io/library/archlinux:base}
repo=$(git -C "$(dirname "$0")/.." rev-parse --show-toplevel)
pkgver=$(sed -n 's/^version = "\(.*\)"/\1/p' "$repo/pyproject.toml")

command -v podman >/dev/null || { echo "podman not found"; exit 2; }
[ -n "$pkgver" ] || { echo "could not read version from pyproject.toml"; exit 2; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

if [ "$ref" = --release ]; then
  echo ">> the release asset source=() names"
else
  echo ">> git archive $ref -> glimta-$pkgver.tar.gz"
  git -C "$repo" archive --prefix="glimta-$pkgver/" -o "$work/glimta-$pkgver.tar.gz" "$ref" || exit 2
fi
cp "$repo/packaging/aur/PKGBUILD" "$work/PKGBUILD"
cp "$repo/packaging/aur/glimta.install" "$work/glimta.install"

# The in-container half. Runs as root first (pacman, useradd), then hands the
# actual build to an unprivileged user because makepkg refuses to run as root.
cat > "$work/in-container.sh" <<'CONTAINER'
set -uo pipefail
say() { printf '\n== %s ==\n' "$*"; }
PAC="pacman --noconfirm --needed --disable-download-timeout"
PKGVER="$1"

say "pacman -Syu + toolchain"
{ echo 'Server = https://geo.mirror.pkgbuild.com/$repo/os/$arch'
  echo 'Server = https://mirror.rackspace.com/archlinux/$repo/os/$arch'
  cat /etc/pacman.d/mirrorlist; } > /tmp/ml && cp /tmp/ml /etc/pacman.d/mirrorlist
for a in 1 2 3; do $PAC -Syu base-devel namcap && break; echo "retry $a"; sleep 5; done

say "arch python"
python --version

# depends + makedepends + checkdepends, resolved names. Pre-installed so
# makepkg -s has nothing to fetch mid-build.
say "pre-install declared dependencies"
for a in 1 2 3; do
  $PAC -S iw polkit python-fastapi uvicorn \
         python-build python-installer python-wheel python-setuptools \
         python-pytest python-httpx python-watchfiles desktop-file-utils && break
  echo "retry $a"; sleep 5
done

useradd -m builder
echo 'builder ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/builder
chmod 440 /etc/sudoers.d/builder

# /work is a bind mount; under rootless podman `mktemp -d`'s 0700 on the host
# lands as 0700 root here, and `builder` then cannot even cd into a subdir of
# it. Open the traversal bit.
chmod 0755 /work
rm -rf /work/build
install -d -o builder -g builder /work/build
cp "/work/PKGBUILD" "/work/glimta.install" /work/build/
chown -R builder:builder /work/build

# From the PRISTINE PKGBUILD, before the source=() override below mutates the
# copy in /work/build - .SRCINFO must carry the real GitHub source= line, not
# the local test tarball this container build stands in for.
say ".SRCINFO from the pristine PKGBUILD (packaging/aur/.SRCINFO - not written automatically; copy by hand after reviewing the diff)"
install -d -o builder -g builder /work/srcinfo
cp /work/build/PKGBUILD /work/build/glimta.install /work/srcinfo/
sudo -u builder bash -lc 'cd /work/srcinfo && makepkg --printsrcinfo' > /work/generated.SRCINFO
cat /work/generated.SRCINFO

if [ -f "/work/glimta-$PKGVER.tar.gz" ]; then
  say "container-only edit: source=() -> the local tarball, sha256sums=() -> SKIP"
  install -o builder -g builder "/work/glimta-$PKGVER.tar.gz" /work/build/
  sed -i -e "s#^source=.*#source=(\"glimta-$PKGVER.tar.gz\")#" \
         -e "s#^sha256sums=.*#sha256sums=('SKIP')#" /work/build/PKGBUILD
else
  say "the PKGBUILD as it stands: makepkg downloads source=() and checks its sum"
  grep -E '^(source|sha256sums)=' /work/build/PKGBUILD
  if grep -q "^sha256sums=.*SKIP" /work/build/PKGBUILD; then
    echo "  sha256sums is SKIP: there is no checksum to check"; exit 1
  fi
fi

say "makepkg -sf --noconfirm --check"
sudo -u builder bash -lc 'cd /work/build && makepkg -sf --noconfirm --check'
mk=$?
say "makepkg exit: $mk"
[ "$mk" -eq 0 ] || exit "$mk"

pkg=$(ls /work/build/*.pkg.tar.zst | head -1)
say "package: $(basename "$pkg")"
bsdtar tvf "$pkg" | sed -n '1,200p'

say ".PKGINFO"
bsdtar -xOqf "$pkg" .PKGINFO

say "content checks"
list=$(bsdtar tf "$pkg"); fail=0
need()  { grep -qE "$1" <<<"$list" || { echo "  MISSING: $2"; fail=1; }; }
absent(){ grep -qE "$1" <<<"$list" && { echo "  UNWANTED: $2"; fail=1; }; }
need   '^usr/bin/glimta$'                      'usr/bin/glimta'
need   '^usr/bin/glimta-scan$'                 'usr/bin/glimta-scan'
need   '^usr/bin/glimta-scan-authorize$'       'usr/bin/glimta-scan-authorize'
need   '^usr/bin/glimta-desktop$'              'usr/bin/glimta-desktop'
need   '^usr/libexec/glimta-scan-helper$'      'usr/libexec/glimta-scan-helper'
absent '^usr/bin/glimta-scan-helper$'          'usr/bin/glimta-scan-helper (should be deleted)'
need   '^usr/libexec/glimta-scan-authorize-helper$' 'usr/libexec/glimta-scan-authorize-helper'
absent '^usr/bin/glimta-scan-authorize-helper$'     'usr/bin/glimta-scan-authorize-helper (should be deleted)'
need   'usr/share/polkit-1/actions/net.glimta.scan.policy'          'polkit policy'
need   'usr/share/polkit-1/actions/net.glimta.authorize.policy'     'authorize polkit policy'
need   'usr/share/applications/net.glimta.Glimta.desktop'           '.desktop (base)'
need   'usr/share/applications/net.glimta.Glimta.Window.desktop'    '.desktop (window)'
need   'usr/share/icons/hicolor/scalable/apps/net.glimta.Glimta.svg' 'scalable icon'
n=$(grep -cE 'hicolor/[0-9]+x[0-9]+/apps/net.glimta.Glimta.png' <<<"$list")
[ "$n" -eq 9 ] || { echo "  png icon count $n, expected 9"; fail=1; }
bsdtar tvf "$pkg" | grep -qE '^-rwxr-xr-x .*usr/libexec/glimta-scan-helper$' \
  || { echo "  helper is not 0755"; fail=1; }
bsdtar tvf "$pkg" | grep -qE '^-rwxr-xr-x .*usr/libexec/glimta-scan-authorize-helper$' \
  || { echo "  authorize helper is not 0755"; fail=1; }
# .INSTALL is now WANTED, not dropped: install=glimta.install exists solely so
# post_remove() can delete the runtime-written polkit rule pacman never
# installed. Check its content, not just its presence - a scriptlet whose
# path drifted from authorize.py's RULES_PATH would pass a bare "is it there".
grep -qE '^\.INSTALL$' <<<"$list" || { echo "  MISSING: .INSTALL (post_remove scriptlet)"; fail=1; }
install_text=$(bsdtar -xOqf "$pkg" .INSTALL)
grep -q "post_remove" <<<"$install_text" || { echo "  .INSTALL has no post_remove()"; fail=1; }
grep -q "/etc/polkit-1/rules.d/45-glimta-scan.rules" <<<"$install_text" \
  || { echo "  .INSTALL does not remove the rule authorize.py actually writes"; fail=1; }

say "pkcheck comes from the same 'polkit' dependency as pkexec (Arch)"
# authorize.py's is_authorised() shells out to pkcheck, not pkexec, to read
# LIVE status - see the depends=() comment in PKGBUILD. This is what turns
# that comment's "expected to already cover it" into a measured fact.
pacman -Qo /usr/bin/pkcheck 2>&1 | tee /dev/stderr | grep -q ' polkit ' \
  || { echo "  pkcheck is not owned by the polkit package on Arch"; fail=1; }

say "namcap PKGBUILD"
sudo -u builder namcap /work/build/PKGBUILD

say "namcap package (regression check on the desktop/icon hooks, unrelated to the new .INSTALL)"
nam=$(sudo -u builder namcap "$pkg")
echo "$nam" | grep -E 'W: |E: ' | grep -v "uninstalled dependency" || true
for pat in \
  "provided by hooks" \
  "unneeded dependency on a package (desktop-file-utils)"; do
  if grep -qF "$pat" <<<"$nam"; then
    echo "  REGRESSION: namcap warning is back -> $pat"; fail=1
  fi
done

say "RESULT"
if [ "$fail" -eq 0 ]; then echo "PASS"; else echo "FAIL"; fi
exit "$fail"
CONTAINER

echo ">> podman run $image"
podman run --rm -v "$work":/work:Z "$image" bash /work/in-container.sh "$pkgver"
rc=$?
echo
[ "$rc" -eq 0 ] && echo "verify-aur-pkgbuild: PASS" || echo "verify-aur-pkgbuild: FAIL (rc=$rc)"
exit "$rc"
