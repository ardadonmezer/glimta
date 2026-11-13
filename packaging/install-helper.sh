#!/bin/sh
# Install the privileged scan helper, the privileged authorize helper, and
# both of their polkit actions.
#
# This is the DEVELOPMENT installer. Since v1.4 there is real packaging (.deb
# and .rpm), and that is what an ordinary installation should use; what this
# script is for is putting a checkout's helpers on a real machine so the
# polkit path can be exercised without building a package first. It does not
# generate the shims itself - packaging/build-helper.sh and
# packaging/build-authorize-helper.sh do that, the same way the package build
# does - so the files that land in /usr/libexec here are the files a package
# would ship, only pointed at a different interpreter.
#
# It must be run as root, and it puts the helper somewhere pkexec will accept:
# root-owned, not writable by anyone else. That rules out a virtualenv, which is
# why a development checkout cannot test this path and uses --scan-via=sudo
# instead.

set -eu

HELPER_DIR=/usr/libexec
HELPER=$HELPER_DIR/glimta-scan-helper
AUTHORIZE_HELPER=$HELPER_DIR/glimta-scan-authorize-helper
ACTIONS=/usr/share/polkit-1/actions
POLICY=net.glimta.scan.policy
AUTHORIZE_POLICY=net.glimta.authorize.policy

here=$(cd "$(dirname "$0")" && pwd)

if [ "$(id -u)" -ne 0 ]; then
    echo "run this as root: sudo $0" >&2
    exit 1
fi

# The interpreter that has glimta importable. Passed in, because on a
# development machine it is a virtualenv and on an installed system it is not.
#
# Give it the ABSOLUTE path - PYTHON=$(pwd)/.venv/bin/python, not
# PYTHON=$(which python3). This script runs under sudo, which resolves the
# command with root's PATH rather than yours, so `which python3` finds the
# system interpreter, which cannot import glimta. The check below catches that,
# but the error reads like a missing package rather than a wrong interpreter.
PYTHON=${PYTHON:-$(command -v python3)}
if ! "$PYTHON" -c 'import glimta' 2>/dev/null; then
    echo "glimta is not importable by $PYTHON" >&2
    echo "set PYTHON=/path/to/python3 and try again" >&2
    exit 1
fi

mkdir -p "$HELPER_DIR"
sh "$here/build-helper.sh" "$HELPER" "$PYTHON"
sh "$here/build-authorize-helper.sh" "$AUTHORIZE_HELPER" "$PYTHON"

# pkexec refuses to run anything that is not owned by root or that others can
# write to. Both of these are the point of the exercise, not tidiness.
# build-helper.sh (and build-authorize-helper.sh) set the mode; ownership is
# this script's to give, because it is the half that runs as root.
chown root:root "$HELPER" "$AUTHORIZE_HELPER"
chmod 0755 "$HELPER" "$AUTHORIZE_HELPER"

install -D -m 0644 -o root -g root "$here/polkit/$POLICY" "$ACTIONS/$POLICY"
install -D -m 0644 -o root -g root "$here/polkit/$AUTHORIZE_POLICY" "$ACTIONS/$AUTHORIZE_POLICY"

echo "installed $HELPER"
echo "installed $ACTIONS/$POLICY"
echo "installed $AUTHORIZE_HELPER"
echo "installed $ACTIONS/$AUTHORIZE_POLICY"
echo
echo "check scanning with:      pkexec $HELPER <interface>"
echo "check authorizing with:   pkexec $AUTHORIZE_HELPER grant"
