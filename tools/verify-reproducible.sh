#!/usr/bin/env bash
# Compares a published linux-x64 archive with a rebuild of the same commit, and names each file that differs.
#
#   tools/verify-reproducible.sh <published.tar.gz> [--ref REF] [--build-dir DIR] [--cpus N] [--fake-date OFFSET]
#   tools/verify-reproducible.sh <published.tar.gz> --compare-with <other.tar.gz>
#
# Without --compare-with it rebuilds with tools/repro-linux.sh (git and Docker), at HEAD unless --ref says otherwise, so
# check out the release's tag first. The other options are passed to repro-linux.sh.
#
# Exit code 0: the two archives are byte-identical. 1: they differ, and each difference is listed. 2: they could not be
# compared. A match says the published archive was built from that commit by these steps. It says nothing about
# whether the download is the one the project published: check SHA256SUMS and its signature first (README.md, Verify a
# download).
#
# It reads the files out of the archives without unpacking them to disk.
set -euo pipefail
usage="usage: verify-reproducible.sh <published.tar.gz> [--ref REF] [--build-dir DIR] [--cpus N] [--fake-date OFFSET] | --compare-with <other.tar.gz>"

die() {
    echo "verify-reproducible.sh: $*" >&2
    exit 2
}

[ $# -ge 1 ] || die "$usage"
published=$1
shift
other=""
passed=()
while [ $# -gt 0 ]; do
    [ $# -ge 2 ] || die "$usage"
    case "$1" in
        --compare-with) other=$2 ;;
        --ref | --build-dir | --cpus | --fake-date) passed+=("$1" "$2") ;;
        *) die "$usage" ;;
    esac
    shift 2
done
[ -f "$published" ] || die "$published is not a file"

if [ -z "$other" ]; then
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    other=$work/rebuilt.tar.gz
    bash "$(dirname "${BASH_SOURCE[0]}")/repro-linux.sh" ${passed[@]+"${passed[@]}"} --output "$other" ||
        die "the rebuild failed, so nothing was compared"
fi
[ -f "$other" ] || die "$other is not a file"

export LC_ALL=C TZ=UTC0
unset TAR_OPTIONS

if cmp -s "$published" "$other"; then
    echo "identical: both have SHA-256 $(sha256sum < "$published" | cut -d' ' -f1)"
    exit 0
fi

# One line per entry: mode, owner, size and time, then the name (the name may hold spaces).
listing() { tar --numeric-owner --full-time -tzvf "$1"; }
published_list=$(listing "$published") || die "$published is not a gzipped tar archive"
other_list=$(listing "$other") || die "$other is not a gzipped tar archive"

declare -A published_meta other_meta
published_names=()
other_names=()
while read -r mode owner size day time name; do
    published_meta[$name]="$mode $owner $size $day $time"
    published_names+=("$name")
done <<< "$published_list"
while read -r mode owner size day time name; do
    other_meta[$name]="$mode $owner $size $day $time"
    other_names+=("$name")
done <<< "$other_list"

digest() { tar -xzOf "$1" -- "$2" | sha256sum | cut -d' ' -f1; }

echo "NOT identical."
echo "  published SHA-256 $(sha256sum < "$published" | cut -d' ' -f1)"
echo "  rebuilt   SHA-256 $(sha256sum < "$other" | cut -d' ' -f1)"
found=0
for name in "${published_names[@]}"; do
    if [ -z "${other_meta[$name]+x}" ]; then
        echo "  only in the published archive: $name"
        found=1
        continue
    fi
    a=$(digest "$published" "$name") || die "$name could not be read from $published"
    b=$(digest "$other" "$name") || die "$name could not be read from $other"
    if [ "$a" != "$b" ]; then
        echo "  differs: $name (content: published ${a:0:16}, rebuilt ${b:0:16})"
        found=1
    elif [ "${published_meta[$name]}" != "${other_meta[$name]}" ]; then
        echo "  differs: $name (same content; published ${published_meta[$name]}, rebuilt ${other_meta[$name]})"
        found=1
    fi
done
for name in "${other_names[@]}"; do
    if [ -z "${published_meta[$name]+x}" ]; then
        echo "  only in the rebuilt archive: $name"
        found=1
    fi
done
if [ "$found" -eq 0 ]; then
    if [ "${published_names[*]}" != "${other_names[*]}" ]; then
        echo "  the same files in another order, or one listed twice"
    else
        echo "  every file is the same: the archives differ only in how tar and gzip wrote them"
    fi
fi
exit 1
