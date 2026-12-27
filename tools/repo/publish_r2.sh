#!/usr/bin/env bash
# publish_r2.sh - upload a tree built by build_repo.sh to a Cloudflare bucket
# through its S3 API, in an order that keeps clients reading a consistent
# repository for as long as possible.
#
# Usage:
#   publish_r2.sh TREE
#   publish_r2.sh --dry-run --remote-list FILE TREE
#
#   TREE           the directory holding apt/ and rpm/
#   --dry-run      print the plan, one "PUT <key>" or "DELETE <key>" line per
#                  operation in the order it would run, and touch no network
#   --remote-list  with --dry-run: what the bucket holds, one "<md5> <key>"
#                  line per object (md5sum's format); an empty file is an
#                  empty bucket
#
# Environment for a real run (none of it is printed):
#   R2_ACCOUNT_ID          the account; the endpoint is
#                          https://<R2_ACCOUNT_ID>.r2.cloudflarestorage.com
#   R2_BUCKET              the bucket
#   AWS_ACCESS_KEY_ID      an API token's S3 access key, read and write on
#   AWS_SECRET_ACCESS_KEY  that bucket
#
# The order, and why:
#   1. packages (apt/pool/, rpm/packages/): new files that nothing refers to yet
#   2. indices (Packages*, Release, Release.gpg, rpm/repodata/ except
#      repomd.xml and repomd.xml.asc): new metadata files, still not the
#      ones a client starts from
#   3. entry points, last of the repository files: InRelease, repomd.xml,
#      repomd.xml.asc
#   4. the key files and glimta.repo
#   5. deleting what the tree no longer has, after everything else, so a
#      client that read the old entry points can still fetch what they name
# An object is uploaded only when it is missing or its MD5 differs from the
# ETag the bucket reports; anything outside apt/ and rpm/ is left alone.
# Packages are served with a long cache lifetime (their names carry their
# version); everything else with "no-cache", so a cache never pairs a new
# entry point with old indices.
#
# Exit status: 0 done, 1 a step failed, 2 usage error.
#
# Tools: bash 4, md5sum, base64; aws (AWS CLI) for a real run.

set -euo pipefail

usage() {
    sed -n '2,/^$/s/^# \{0,1\}//p' "$0" >&2
    exit 2
}

DRY_RUN=0
REMOTE_LIST=
TREE=
while [ $# -gt 0 ]; do
    case $1 in
        --dry-run) DRY_RUN=1; shift ;;
        --remote-list) REMOTE_LIST=${2:?}; shift 2 ;;
        -h|--help) usage ;;
        -*) echo "publish_r2: unknown option: $1" >&2; usage ;;
        *) [ -z "$TREE" ] || usage; TREE=${1%/}; shift ;;
    esac
done
[ -n "$TREE" ] || usage
[ -d "$TREE/apt" ] && [ -d "$TREE/rpm" ] || { echo "publish_r2: $TREE has no apt/ and rpm/" >&2; exit 2; }
if [ "$DRY_RUN" = 1 ]; then
    [ -n "$REMOTE_LIST" ] && [ -f "$REMOTE_LIST" ] || { echo "publish_r2: --dry-run needs --remote-list FILE" >&2; exit 2; }
    REMOTE_LIST=$(cd "$(dirname "$REMOTE_LIST")" && pwd)/$(basename "$REMOTE_LIST")
else
    [ -z "$REMOTE_LIST" ] || { echo "publish_r2: --remote-list is for --dry-run only" >&2; exit 2; }
fi

fail() { echo "publish_r2: $*" >&2; exit 1; }

PACKAGE_CACHE="public, max-age=604800"
OTHER_CACHE="no-cache"

# 1-4 as in the header; anything else in the tree stops the run, because
# nothing here knows where in the order it belongs.
group_of() {
    case $1 in
        apt/pool/*|rpm/packages/*) echo 1 ;;
        apt/dists/*/InRelease|rpm/repodata/repomd.xml|rpm/repodata/repomd.xml.asc) echo 3 ;;
        apt/dists/*|rpm/repodata/*) echo 2 ;;
        apt/glimta.asc|rpm/RPM-GPG-KEY-glimta|rpm/glimta.repo) echo 4 ;;
        *) echo 0 ;;
    esac
}

# Within group 3 the apt entry point goes first, then repomd.xml and its
# signature, in that order.
entry_rank() {
    case $1 in
        apt/*) echo 1 ;;
        rpm/repodata/repomd.xml) echo 2 ;;
        *) echo 3 ;;
    esac
}

content_type() {
    case $1 in
        *.deb) echo application/vnd.debian.binary-package ;;
        *.rpm) echo application/x-rpm ;;
        *.gz) echo application/gzip ;;
        *.bz2) echo application/x-bzip2 ;;
        *.xz) echo application/x-xz ;;
        *.zst) echo application/zstd ;;
        *.xml) echo application/xml ;;
        *.sqlite) echo application/octet-stream ;;
        *) echo text/plain ;;
    esac
}

# --- what the tree has -----------------------------------------------------

declare -A LOCAL_MD5=()
declare -a BY_GROUP_1=() BY_GROUP_2=() BY_GROUP_3=() BY_GROUP_4=()
shopt -s globstar nullglob dotglob
cd "$TREE"
for path in **; do
    [ -f "$path" ] || continue
    [ ! -L "$path" ] || fail "symbolic link in the tree: $path"
    g=$(group_of "$path")
    [ "$g" != 0 ] || fail "unexpected file in the tree: $path"
    sum=$(md5sum < "$path")
    LOCAL_MD5[$path]=${sum%% *}
    case $g in
        1) BY_GROUP_1+=("$path") ;;
        2) BY_GROUP_2+=("$path") ;;
        3) BY_GROUP_3+=("$path") ;;
        4) BY_GROUP_4+=("$path") ;;
    esac
done
[ ${#LOCAL_MD5[@]} -gt 0 ] || fail "the tree is empty"

# --- what the bucket has ---------------------------------------------------

declare -A REMOTE_MD5=()
if [ "$DRY_RUN" = 0 ]; then
    for v in R2_ACCOUNT_ID R2_BUCKET AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY; do
        [ -n "${!v:-}" ] || fail "$v is not set"
    done
    command -v aws >/dev/null || fail "the aws command is not installed"
    export AWS_DEFAULT_REGION=auto
    # The region is required by the CLI and not used by the bucket's API.
    # The CLI's newer default of adding its own checksum to every request is
    # turned off; each upload carries a Content-MD5 instead, which the
    # bucket checks before it stores the object.
    export AWS_REQUEST_CHECKSUM_CALCULATION=WHEN_REQUIRED
    export AWS_RESPONSE_CHECKSUM_VALIDATION=WHEN_REQUIRED
    ENDPOINT="https://${R2_ACCOUNT_ID}.r2.cloudflarestorage.com"
    S3API=(aws s3api --endpoint-url "$ENDPOINT")
    REMOTE_LIST=$(mktemp)
    trap 'rm -f "$REMOTE_LIST"' EXIT
    for prefix in apt/ rpm/; do
        "${S3API[@]}" list-objects-v2 --bucket "$R2_BUCKET" --prefix "$prefix" \
            --query 'Contents[].[ETag,Key]' --output text > "$REMOTE_LIST.part" \
            || fail "could not list the bucket"
        # "None" is what the CLI prints for an empty prefix; an ETag comes in
        # double quotes.
        while IFS=$'\t' read -r etag key; do
            [ "$etag" = None ] && continue
            etag=${etag//\"/}
            printf '%s  %s\n' "$etag" "$key"
        done < "$REMOTE_LIST.part" >> "$REMOTE_LIST"
        rm -f "$REMOTE_LIST.part"
    done
fi
while read -r md5 key; do
    [ -n "${key:-}" ] || continue
    REMOTE_MD5[$key]=$md5
done < "$REMOTE_LIST"

# --- the plan --------------------------------------------------------------

declare -a PLAN=()
plan_puts() {
    local path
    for path in "$@"; do
        [ "${REMOTE_MD5[$path]:-}" = "${LOCAL_MD5[$path]}" ] || PLAN+=("PUT $path")
    done
}
sorted() { [ $# -eq 0 ] || printf '%s\n' "$@" | LC_ALL=C sort; }

mapfile -t g1 < <(sorted "${BY_GROUP_1[@]}")
mapfile -t g2 < <(sorted "${BY_GROUP_2[@]}")
mapfile -t g3 < <(for p in "${BY_GROUP_3[@]}"; do printf '%s %s\n' "$(entry_rank "$p")" "$p"; done \
                    | LC_ALL=C sort | cut -d' ' -f2-)
mapfile -t g4 < <(sorted "${BY_GROUP_4[@]}")
plan_puts "${g1[@]}"
plan_puts "${g2[@]}"
plan_puts "${g3[@]}"
plan_puts "${g4[@]}"
mapfile -t gone < <(for key in "${!REMOTE_MD5[@]}"; do
                        case $key in apt/*|rpm/*) [ -n "${LOCAL_MD5[$key]:-}" ] || echo "$key" ;; esac
                    done | LC_ALL=C sort)
for key in "${gone[@]}"; do
    PLAN+=("DELETE $key")
done

puts=0 deletes=0
for op in "${PLAN[@]}"; do
    case $op in PUT*) puts=$((puts + 1)) ;; DELETE*) deletes=$((deletes + 1)) ;; esac
done
kept=$(( ${#LOCAL_MD5[@]} - puts ))

if [ "$DRY_RUN" = 1 ]; then
    for op in "${PLAN[@]}"; do
        echo "$op"
    done
    echo "publish_r2: dry run, $puts PUT, $deletes DELETE, $kept unchanged" >&2
    exit 0
fi

# --- the run ---------------------------------------------------------------

md5_base64() {
    local hex=$1 bin=""
    bin=$(sed 's/../\\x&/g' <<<"$hex")
    printf '%b' "$bin" | base64
}

for op in "${PLAN[@]}"; do
    key=${op#* }
    case $op in
        PUT*)
            if [ "$(group_of "$key")" = 1 ]; then cache=$PACKAGE_CACHE; else cache=$OTHER_CACHE; fi
            "${S3API[@]}" put-object --bucket "$R2_BUCKET" --key "$key" --body "$key" \
                --cache-control "$cache" --content-type "$(content_type "$key")" \
                --content-md5 "$(md5_base64 "${LOCAL_MD5[$key]}")" > /dev/null \
                || fail "upload failed: $key"
            ;;
        DELETE*)
            "${S3API[@]}" delete-object --bucket "$R2_BUCKET" --key "$key" > /dev/null \
                || fail "delete failed: $key"
            ;;
    esac
    echo "$op"
done
echo "publish_r2: $puts uploaded, $deletes deleted, $kept unchanged"
