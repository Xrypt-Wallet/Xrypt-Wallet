#!/usr/bin/env bash
# Checks that a macOS program for Apple Silicon carries a whole ad hoc signature. The release builds that program on Linux,
# where the .NET SDK signs it and no codesign exists to look at the result, and a Mac with Apple Silicon starts no program
# without a valid signature. The signature must cover the file up to where it begins, and the hash of every page must match.
#
#   tools/check-mac-signature.sh <program>
set -euo pipefail

[ $# -eq 1 ] || { echo "usage: check-mac-signature.sh <program>" >&2; exit 2; }
perl -MDigest::SHA=sha256 -e '
    use strict; use warnings FATAL => "all";
    sub fail { print STDERR "check-mac-signature.sh: $ARGV[0]: $_[0]\n"; exit 1 }
    open(my $file, "<:raw", $ARGV[0]) or fail("cannot be read");
    my $b = do { local $/; <$file> } // "";
    length($b) > 32 or fail("is not a program");
    my ($magic, $cpu, undef, undef, $commands) = unpack("V5", $b);
    $magic == 0xfeedfacf && $cpu == 0x0100000c or fail("is not a macOS program for Apple Silicon");

    # Load command 0x1d (LC_CODE_SIGNATURE) says where the signature is; it is the last thing in the file.
    my ($at, $start, $size) = (32);
    for (1 .. $commands) {
        my ($command, $length) = unpack("V2", substr($b, $at, 8));
        ($start, $size) = unpack("V2", substr($b, $at + 8, 8)) if $command == 0x1d;
        $at += $length;
    }
    defined $start or fail("has no signature");
    $start + $size == length($b) or fail("has a signature that does not end the file");

    my ($super, undef, $blobs) = unpack("N3", substr($b, $start, 12));
    $super == 0xfade0cc0 or fail("has no signature that can be read");
    my $directory;
    for my $i (0 .. $blobs - 1) {
        my ($type, $offset) = unpack("N2", substr($b, $start + 12 + 8 * $i, 8));
        $directory = $start + $offset if $type == 0;
    }
    defined $directory or fail("has a signature without a code directory");
    my ($kind, undef, undef, $flags, $hashes, undef, undef, $pages, $covered) = unpack("N9", substr($b, $directory, 36));
    my ($width, $algorithm, undef, $shift) = unpack("C4", substr($b, $directory + 36, 4));
    $kind == 0xfade0c02 && $algorithm == 2 && $width == 32 or fail("has a code directory that is not SHA-256");
    $flags & 2 or fail("is not signed ad hoc");
    my $page = 1 << $shift;
    $covered == $start && $pages == int(($covered + $page - 1) / $page) or fail("has a signature that does not cover all of it");
    for my $i (0 .. $pages - 1) {
        my $from = $i * $page;
        my $length = $from + $page > $covered ? $covered - $from : $page;
        sha256(substr($b, $from, $length)) eq substr($b, $directory + $hashes + $i * $width, $width)
            or fail("differs from its signature (page $i of $pages)");
    }
    print "$ARGV[0] is signed ad hoc, and all $pages pages match the signature.\n";
' "$1"
