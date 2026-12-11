#!/usr/bin/env bash
# Installs the public release key and prints its fingerprint where the documents show it (RELEASE.md, Signing the
# checksums). It checks the key first: one primary key, public only, the user ID "Xrypt releases" and no other, able
# to sign, not expired and not revoked. Then it writes release-key/xrypt-releases.asc (the armored key and nothing
# else) and release-key/FINGERPRINT, and rewrites the fingerprint blocks in README.md, SECURITY.md and RELEASE.md.
# When any check fails it changes nothing. It never reads a secret key: a file that holds one is refused before gpg
# sees it.
#
#   set-release-key.sh <public-key.asc>
#
# Export the public key with: gpg --armor --output xrypt-releases.asc --export "Xrypt releases"
# The script runs under the bash 3.2 of macOS as well, so it uses no associative arrays and no GNU-only options.
set -euo pipefail

fail() {
  echo "$*" >&2
  exit 1
}

[ $# -eq 1 ] || fail "usage: set-release-key.sh <public-key.asc>"
input=$1
[ -f "$input" ] || fail "$input is not a file."
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
docs="README.md SECURITY.md RELEASE.md"
command -v gpg > /dev/null 2>&1 || fail "gpg is not installed (GnuPG 2.2 or later is needed)."

# Plain ASCII armor only. A binary export, or the UTF-16 that a Windows PowerShell 5.1 redirect writes, is refused.
if LC_ALL=C grep -q '[^[:print:][:space:]]' "$input"; then
  fail "$input is not plain ASCII armor. Export the key with: gpg --armor --output <file> --export \"Xrypt releases\""
fi
if LC_ALL=C grep -q 'PRIVATE KEY BLOCK' "$input"; then
  fail "$input holds a secret key. Export the public key only: gpg --armor --output <file> --export \"Xrypt releases\""
fi

work=$(mktemp -d)
cleanup() {
  GNUPGHOME="$work/gnupg" gpgconf --kill all > /dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
# mkdir -m fails in Git Bash on Windows, where chmod alone succeeds.
mkdir "$work/gnupg"
chmod 700 "$work/gnupg"
export GNUPGHOME="$work/gnupg" # a throwaway keyring; --show-keys imports nothing into it

# One public key block, with LF endings and without its armor headers (Version, Comment), which are not part of the
# key and could carry text of their own.
awk '
  { sub(/\r$/, "") }
  $0 == "-----BEGIN PGP PUBLIC KEY BLOCK-----" { begins++; if (state == 0) { state = 1; print; next } }
  state == 1 && $0 == "" { state = 2; print; next }
  state == 1 { if ($0 !~ /^[A-Za-z][A-Za-z-]*: /) bad = 1; next }
  state == 2 && $0 == "-----END PGP PUBLIC KEY BLOCK-----" { state = 3; print; next }
  state == 2 { if ($0 !~ /^=?[A-Za-z0-9+\/]+=*$/) bad = 1; print; next }
  END { if (begins != 1 || state != 3 || bad) exit 1 }' "$input" > "$work/key.asc" ||
  fail "$input does not hold exactly one ASCII-armored public key block."

listing=$(gpg --batch --with-colons --fixed-list-mode --show-keys "$work/key.asc" 2> /dev/null) ||
  fail "gpg cannot read $input as a public key."
# A fpr record straight after the pub record is the primary key's. In the capabilities (field 12), an upper-case S
# means the key as a whole can still sign.
result=$(printf '%s\n' "$listing" | awk -F: -v now="$(date +%s)" '
  $1 == "pub" { pubs++; primary = 1; validity = $2; expires = $7; caps = $12; next }
  $1 == "sec" || $1 == "ssb" { secret++ }
  $1 == "fpr" && primary { fpr = $10; primary = 0 }
  $1 == "sub" { primary = 0 }
  $1 == "uid" || $1 == "uat" { uids++; if ($1 == "uid" && $10 == "Xrypt releases" && $2 != "r") named++ }
  END {
    if (secret) print "secret"
    else if (pubs != 1) print "count"
    else if (validity == "r") print "revoked"
    else if (validity == "e" || (expires != "" && expires + 0 <= now + 0)) print "expired"
    else if (validity == "i" || validity == "d") print "invalid"
    else if (uids != 1 || named != 1) print "uid"
    else if (index(caps, "S") == 0) print "sign"
    else if (fpr !~ /^[0-9A-F]+$/ || length(fpr) != 40) print "fpr"
    else print "ok " fpr
  }')
case "$result" in
  "ok "*) fpr=${result#ok } ;;
  secret) fail "$input holds a secret key. Export the public key only." ;;
  count) fail "$input does not hold exactly one primary key." ;;
  revoked) fail "The key in $input is revoked." ;;
  expired) fail "The key in $input has expired. Extend it (gpg --quick-set-expire <fingerprint> 2y) and export it again." ;;
  invalid) fail "The key in $input is not valid." ;;
  uid) fail "The key in $input must have exactly one user ID, \"Xrypt releases\", with no name, email or comment." ;;
  sign) fail "The key in $input cannot sign." ;;
  *) fail "The key in $input has no version 4 fingerprint (40 hex digits)." ;;
esac
grouped=$(printf '%s\n' "$fpr" | sed 's/..../& /g; s/ $//')

# Every document is rewritten in the work folder first, so a document without its block changes nothing.
for doc in $docs; do
  [ -f "$root/$doc" ] || fail "$doc is missing, so nothing was changed."
  awk -v line="\`$grouped\`" '
    $0 == "<!-- release-key:fingerprint -->" { opens++; if (inside) bad = 1; inside = 1; print; print line; next }
    $0 == "<!-- /release-key:fingerprint -->" { closes++; if (!inside) bad = 1; inside = 0; print; next }
    inside { next }
    { print }
    END { if (opens != 1 || closes != 1 || bad) exit 1 }' "$root/$doc" > "$work/$doc" ||
    fail "$doc does not hold exactly one release-key fingerprint block, so nothing was changed."
done
printf '%s\n' "$fpr" > "$work/FINGERPRINT"

mkdir -p "$root/release-key"
cp "$work/key.asc" "$root/release-key/xrypt-releases.asc"
cp "$work/FINGERPRINT" "$root/release-key/FINGERPRINT"
for doc in $docs; do
  cp "$work/$doc" "$root/$doc"
done
echo "Installed the release key $grouped. Review the changes, then commit release-key/, README.md, SECURITY.md and RELEASE.md."
