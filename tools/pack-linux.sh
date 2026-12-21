#!/usr/bin/env bash
# Packs a published linux-x64 folder into the release tar.gz. tools/repro-linux.sh calls it, and the release workflow
# builds through that script, so a published archive and a local rebuild are packed by the same commands.
#
#   SOURCE_DATE_EPOCH=<seconds> tools/pack-linux.sh <published-dir> <archive.tar.gz>
#
# Everything that could differ between two packings of the same files is fixed here: the order of the entries, the
# owner (0, with no names, so that extracting as root gives root's files and not an account that happens to have the
# builder's numeric id), the modes (whatever the umask of the publish was), the time (the commit's, not the build's),
# the tar format, and a gzip header that holds no file name and no time. Two packings of the same bytes on one tar and
# gzip version are byte-identical. repro-linux.sh runs this inside the pinned SDK image, which fixes those versions.
set -euo pipefail

fail() {
    echo "pack-linux.sh: $*" >&2
    exit 1
}

[ $# -eq 2 ] || fail "usage: pack-linux.sh <published-dir> <archive.tar.gz>"
src=$1
out=$2
[[ "${SOURCE_DATE_EPOCH:-}" =~ ^[0-9]+$ ]] || fail "set SOURCE_DATE_EPOCH to the commit's time in seconds since 1970"
tar --version 2> /dev/null | grep -q 'GNU tar' || fail "GNU tar is needed, since its options fix the metadata"

# The files of the archive: the program and the documents that must travel with it (the notices of the libraries built
# into it, and SECURITY.md, which the program refers users to). publish-linux.sh puts the same documents beside the
# program.
program=Xrypt
docs=(README.md SECURITY.md CHANGELOG.md LICENSE THIRD-PARTY-NOTICES.md)

# Settings from the environment that tar or gzip would add to the command line.
unset TAR_OPTIONS GZIP
export LC_ALL=C TZ=UTC0

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
[ -f "$src/$program" ] || fail "$src/$program is missing; publish first"
install -m 0755 "$src/$program" "$stage/$program"
for f in "${docs[@]}"; do
    [ -f "$src/$f" ] || fail "$src/$f is missing; publish-linux.sh copies the documents beside the program"
    install -m 0644 "$src/$f" "$stage/$f"
done

# Sorted by name (LC_ALL=C above): the order on the command line is the order in the archive.
mapfile -t names < <(printf '%s\n' "$program" "${docs[@]}" | sort)

mkdir -p "$(dirname "$out")"
# gzip -n stores neither a name nor a time. tar writes to a pipe, so that gzip is chosen here and not by tar.
tar --format=gnu --owner=0 --group=0 --numeric-owner --mtime="@$SOURCE_DATE_EPOCH" -C "$stage" -cf - "${names[@]}" |
    gzip -n > "$out.part"
mv -f "$out.part" "$out"
