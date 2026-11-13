#!/bin/sh
# Generate the privileged authorize helper's shim from its template.
#
# The counterpart to build-helper.sh, for glimta/core/authorize.py instead of
# glimta/core/scanner/helper.py. Kept as its own small script rather than a
# parameter added to build-helper.sh: the two shims are identical in shape but
# name different templates and outputs, and build-helper.sh is already
# exercised by a real, verified packaging path on three distributions - not
# worth touching to save four near-identical lines.
#
# Usage: build-authorize-helper.sh <output-path> [interpreter]

set -eu

if [ $# -lt 1 ] || [ $# -gt 2 ]; then
    echo "usage: $0 <output-path> [interpreter]" >&2
    exit 2
fi

out=$1
python=${2:-/usr/bin/python3}

here=$(cd "$(dirname "$0")" && pwd)
template=$here/glimta-scan-authorize-helper.in

sed "s|@PYTHON@|$python|" "$template" > "$out"
chmod 0755 "$out"
