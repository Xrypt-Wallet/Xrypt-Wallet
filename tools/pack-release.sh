#!/usr/bin/env bash
# Packs a published folder into the release archive of its platform: a tar.gz for Linux and macOS, a zip for Windows.
# tools/repro-build.sh calls it, and the release workflow builds through that script, so a published archive and a local
# rebuild are packed by the same commands.
#
#   SOURCE_DATE_EPOCH=<seconds> tools/pack-release.sh <rid> <published-dir> <archive>
#
# Everything that could differ between two packings of the same files is fixed here: the order of the entries, the
# owner (0, with no names, so that extracting as root gives root's files and not an account that happens to have the
# builder's numeric id), the modes (whatever the umask of the publish was), the time (the commit's, not the build's),
# the archive format, and a gzip header that holds no file name and no time. Two packings of the same bytes with the same
# versions of tar, gzip and Perl are byte-identical. repro-build.sh runs this inside the pinned SDK image, which fixes
# those versions.
set -euo pipefail

fail() {
    echo "pack-release.sh: $*" >&2
    exit 1
}

[ $# -eq 3 ] || fail "usage: pack-release.sh <rid> <published-dir> <archive>"
rid=$1
src=$2
out=$3
case "$rid" in
    linux-x64 | osx-arm64) program=Xrypt ;;
    win-x64) program=Xrypt.exe ;;
    *) fail "there is no release archive for $rid" ;;
esac
[[ "${SOURCE_DATE_EPOCH:-}" =~ ^[0-9]+$ ]] || fail "set SOURCE_DATE_EPOCH to the commit's time in seconds since 1970"

# The files of the archive: the program and the documents that must travel with it (the notices of the libraries built
# into it, and SECURITY.md, which the program refers users to). tools/publish-release.sh puts the same documents beside
# the program.
docs=(README.md SECURITY.md CHANGELOG.md LICENSE THIRD-PARTY-NOTICES.md)

# Settings from the environment that tar or gzip would add to the command line.
unset TAR_OPTIONS GZIP
export LC_ALL=C TZ=UTC0

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
[ -f "$src/$program" ] || fail "$src/$program is missing; publish first"
install -m 0755 "$src/$program" "$stage/$program"
for f in "${docs[@]}"; do
    [ -f "$src/$f" ] || fail "$src/$f is missing; tools/publish-release.sh copies the documents beside the program"
    install -m 0644 "$src/$f" "$stage/$f"
done

# Sorted by name (LC_ALL=C above): the order on the command line is the order in the archive.
mapfile -t names < <(printf '%s\n' "$program" "${docs[@]}" | sort)

mkdir -p "$(dirname "$out")"
if [ "$rid" = win-x64 ]; then
    # Plain deflated entries: the sizes in front of the data, and neither Unix modes nor extra fields. A zip keeps local
    # time in steps of two seconds, and TZ above makes that UTC.
    perl -MIO::Compress::Zip=:all -e '
        use strict; use warnings FATAL => "all";
        my ($out, $dir, @names) = @ARGV;
        my $zip;
        for my $name (@names) {
            my @entry = (Name => $name, Time => $ENV{SOURCE_DATE_EPOCH}, Method => ZIP_CM_DEFLATE, -Level => 9,
                         Minimal => 1, Stream => 0, Zip64 => 0, OS_Code => 0, ExtAttr => 0, BinModeIn => 1);
            if ($zip) { $zip->newStream(@entry) or die "zip: $ZipError\n" }
            else { $zip = IO::Compress::Zip->new($out, @entry) or die "zip: $ZipError\n" }
            open(my $file, "<:raw", "$dir/$name") or die "$dir/$name: $!\n";
            while (1) {
                my $read = read($file, my $block, 1 << 20) // die "$dir/$name: $!\n";
                last unless $read;
                $zip->write($block) == $read or die "zip: $ZipError\n";
            }
        }
        $zip->close or die "zip: $ZipError\n"' "$out.part" "$stage" "${names[@]}" || fail "the zip could not be written"
else
    tar --version 2> /dev/null | grep -q 'GNU tar' || fail "GNU tar is needed, since its options fix the metadata"
    # gzip -n stores neither a name nor a time. tar writes to a pipe, so that gzip is chosen here and not by tar.
    tar --format=gnu --owner=0 --group=0 --numeric-owner --mtime="@$SOURCE_DATE_EPOCH" -C "$stage" -cf - "${names[@]}" |
        gzip -n > "$out.part"
fi
mv -f "$out.part" "$out"
