#!/bin/sh
# Generate the privileged scan helper's shim from its template.
#
# The shim is three lines of Python that hand control to
# glimta.core.scanner.helper. It exists at all because pkexec runs a file at an
# absolute path, not a module, and because that file's shebang has to name the
# interpreter that can import glimta - which differs between a development
# checkout (a virtualenv) and an installed system (/usr/bin/python3).
#
# It is generated HERE, at build time, rather than by the installer: a package
# build (.deb, .rpm) has no root and no installed glimta to write it with, and
# a shim assembled inside an installer is a shim nobody can inspect or test
# before it is already in /usr/libexec. This script writes a file; making it
# root-owned is the installer's business, and deliberately not done here.
#
# Usage: build-helper.sh <output-path> [interpreter]

set -eu

if [ $# -lt 1 ] || [ $# -gt 2 ]; then
    echo "usage: $0 <output-path> [interpreter]" >&2
    exit 2
fi

out=$1
python=${2:-/usr/bin/python3}

here=$(cd "$(dirname "$0")" && pwd)
template=$here/glimta-scan-helper.in

sed "s|@PYTHON@|$python|" "$template" > "$out"
chmod 0755 "$out"
