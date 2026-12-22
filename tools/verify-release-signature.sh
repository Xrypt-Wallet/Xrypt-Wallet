#!/usr/bin/env bash
# Checks a release's SHA256SUMS.asc against the release key pinned in this repository (release-key/), as the
# maintainer does before publishing, the release workflow's draft-signature job does on the draft (a run with
# check_draft), and its signature job does after publishing (RELEASE.md, Signing the checksums). It prints OK, or one
# line saying why not, and exits non-zero on any failure. It refuses to run while release-key/FINGERPRINT says
# PENDING, and it uses the network only with --download.
#
#   verify-release-signature.sh <dir> [tag]              <dir>/SHA256SUMS and <dir>/SHA256SUMS.asc
#   verify-release-signature.sh --download <tag> [dir]   fetches both from the published release first
#   verify-release-signature.sh --files <dir> [tag]      also checks everything else in <dir> against SHA256SUMS
#
# With a tag, the list must be that release's own: every file it names starts with Xrypt-<tag>-. The signature alone
# does not say which release it belongs to, so the signed list of an older one passes without a tag.
#
# --download takes the repository from GITHUB_REPOSITORY (owner/name), or Xrypt-Wallet/Xrypt-Wallet. The script runs
# under the bash 3.2 of macOS as well, so it uses no associative arrays and no GNU-only options.
set -euo pipefail

fail() {
  echo "$*" >&2
  exit 1
}

usage="usage: verify-release-signature.sh <dir> [tag] | --download <tag> [dir] | --files <dir> [tag]"
mode=dir
tag=""
dir=""
case "${1:-}" in
  --download)
    { [ $# -eq 2 ] || [ $# -eq 3 ]; } || fail "$usage"
    mode=download; tag=$2; dir=${3:-} ;;
  --files)
    { [ $# -eq 2 ] || [ $# -eq 3 ]; } || fail "$usage"
    mode=files; dir=$2; tag=${3:-} ;;
  "" | -*)
    fail "$usage" ;;
  *)
    { [ $# -eq 1 ] || [ $# -eq 2 ]; } || fail "$usage"
    dir=$1; tag=${2:-} ;;
esac
semver='^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'
if [ "$mode" = download ] || [ -n "$tag" ]; then
  [[ $tag =~ $semver ]] || fail "'$tag' is not a version tag such as v1.2.3 or v1.2.3-rc.1."
fi

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
key="$root/release-key/xrypt-releases.asc"

# The fingerprint is the single source of truth, so nothing is checked before it names a key.
[ -f "$root/release-key/FINGERPRINT" ] || fail "release-key/FINGERPRINT is missing."
fpr=$(cat "$root/release-key/FINGERPRINT")
if [ "$fpr" = PENDING ]; then
  fail "No release key is published yet (release-key/FINGERPRINT says PENDING), so there is no signature to check."
fi
hex40='^[0-9A-F]{40}$'
[[ $fpr =~ $hex40 ]] || fail "release-key/FINGERPRINT is neither PENDING nor 40 upper-case hex digits."
[ -f "$key" ] || fail "release-key/xrypt-releases.asc is missing, though release-key/FINGERPRINT names a key."
command -v gpg > /dev/null 2>&1 || fail "gpg is not installed (GnuPG 2.2 or later is needed)."

work=$(mktemp -d)
cleanup() {
  GNUPGHOME="$work/gnupg" gpgconf --kill all > /dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
# mkdir -m fails in Git Bash on Windows, where chmod alone succeeds.
mkdir "$work/gnupg"
chmod 700 "$work/gnupg"
export GNUPGHOME="$work/gnupg" # a throwaway keyring that holds the release key and nothing else

if [ "$mode" = download ]; then
  repo=${GITHUB_REPOSITORY:-Xrypt-Wallet/Xrypt-Wallet}
  repo_name='^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$'
  [[ $repo =~ $repo_name ]] || fail "'$repo' is not a repository name (owner/name)."
  command -v curl > /dev/null 2>&1 || fail "curl is needed for --download."
  [ -n "$dir" ] || dir="$work/download"
  mkdir -p "$dir"
  base="https://github.com/$repo/releases/download/$tag"
  got=no
  # A release's assets can lag behind its publication, so three tries, 20 seconds apart.
  for try in 1 2 3; do
    rm -f "$dir/SHA256SUMS" "$dir/SHA256SUMS.asc"
    if curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 -o "$dir/SHA256SUMS" "$base/SHA256SUMS" 2> /dev/null &&
      curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 -o "$dir/SHA256SUMS.asc" "$base/SHA256SUMS.asc" 2> /dev/null; then
      got=yes
      break
    fi
    if [ "$try" -lt 3 ]; then
      sleep 20
    fi
  done
  [ "$got" = yes ] || fail "SHA256SUMS and SHA256SUMS.asc could not both be downloaded from the release $tag of $repo (missing, or not published)."
fi

[ -d "$dir" ] || fail "$dir is not a folder."
[ -f "$dir/SHA256SUMS" ] || fail "$dir has no SHA256SUMS."
[ -f "$dir/SHA256SUMS.asc" ] || fail "$dir has no SHA256SUMS.asc, so its SHA256SUMS is not signed."

# The pinned key: public only, exactly one primary key, and the one the fingerprint names. A fpr record straight
# after the pub record is the primary key's.
if LC_ALL=C grep -q 'PRIVATE KEY BLOCK' "$key"; then
  fail "release-key/xrypt-releases.asc holds a secret key. Remove it from the repository."
fi
listing=$(gpg --batch --with-colons --fixed-list-mode --show-keys "$key" 2> /dev/null) ||
  fail "gpg cannot read release-key/xrypt-releases.asc."
shown=$(printf '%s\n' "$listing" | awk -F: '
  $1 == "pub" { pubs++; primary = 1; next }
  $1 == "sec" || $1 == "ssb" { secret++ }
  $1 == "fpr" && primary { fpr = $10; primary = 0 }
  $1 == "sub" { primary = 0 }
  END { printf "%d %d %s\n", pubs, secret, fpr }')
[ "$shown" = "1 0 $fpr" ] || fail "release-key/xrypt-releases.asc is not the one public key release-key/FINGERPRINT names."
gpg --batch --quiet --import "$key" > /dev/null 2>&1 || fail "gpg could not import release-key/xrypt-releases.asc."

status=$(gpg --batch --no-tty --status-fd 1 --verify "$dir/SHA256SUMS.asc" "$dir/SHA256SUMS" 2> /dev/null) || true
has() {
  printf '%s\n' "$status" | grep -Eq "^\[GNUPG:\] ($1)( |\$)"
}
if has PLAINTEXT; then
  fail "SHA256SUMS.asc is not a detached signature: it carries a signed text of its own."
elif has BADSIG; then
  fail "SHA256SUMS.asc is a bad signature: SHA256SUMS or the signature was changed after signing."
elif has 'ERRSIG|NO_PUBKEY'; then
  fail "SHA256SUMS.asc was not made by the release key $fpr."
elif has REVKEYSIG; then
  fail "SHA256SUMS.asc was made by a release key that has been revoked."
elif has EXPKEYSIG; then
  fail "SHA256SUMS.asc was made by a release key that has expired."
elif has EXPSIG; then
  fail "SHA256SUMS.asc is a signature that has expired."
fi

# Every signature in the file must be a good one whose primary key (the last field of VALIDSIG) is the pinned key.
counts=$(printf '%s\n' "$status" | awk -v f="$fpr" '
  $1 == "[GNUPG:]" && $2 == "NEWSIG" { sigs++ }
  $1 == "[GNUPG:]" && $2 == "GOODSIG" { good++ }
  $1 == "[GNUPG:]" && $2 == "VALIDSIG" && $NF == f { valid++ }
  END { printf "%d %d %d\n", sigs, good, valid }')
set -- $counts
if [ "$1" -lt 1 ] || [ "$1" != "$2" ] || [ "$1" != "$3" ]; then
  fail "SHA256SUMS.asc holds no valid signature by the release key $fpr."
fi

# A signed list that names no file vouches for nothing. Lines are "<64 hex digits>  <name>" (or " *<name>"), as
# sha256sum writes them.
listed=$(awk '
  { line = $0; sub(/\r$/, "", line) }
  length(line) > 66 && substr(line, 1, 64) ~ /^[0-9a-fA-F]+$/ && (substr(line, 65, 2) == "  " || substr(line, 65, 2) == " *") { print substr(line, 67) }' "$dir/SHA256SUMS")
[ -n "$listed" ] || fail "SHA256SUMS lists no file."
if [ -n "$tag" ]; then
  # The part after the tag is compared too, so that v1.2.3 does not take the list of v1.2.3-rc.1.
  other=$(printf '%s\n' "$listed" | awk -v p="Xrypt-$tag-" '
    (index($0, p) != 1 || substr($0, length(p) + 1) !~ /^(win|linux|osx|browser)-/) && !found { found = 1; print }')
  [ -z "$other" ] || fail "SHA256SUMS is not the list of $tag: it names $other."
fi

if [ "$mode" = files ]; then
  if command -v sha256sum > /dev/null 2>&1; then
    hasher="sha256sum"
  elif command -v shasum > /dev/null 2>&1; then
    hasher="shasum -a 256"
  else
    fail "Neither sha256sum nor shasum is installed."
  fi
  checked=0
  shopt -s dotglob nullglob # hidden files are files of the folder too
  for path in "$dir"/*; do
    name=${path##*/}
    if [ -L "$path" ] || [ ! -f "$path" ]; then
      fail "$name is not a plain file. The folder may hold only the files of the release."
    fi
    case "$name" in SHA256SUMS | SHA256SUMS.asc) continue ;; esac
    # Lines are "<64 hex digits>  <name>" (or " *<name>"), as sha256sum writes them.
    expected=$(awk -v n="$name" '
      { line = $0; sub(/\r$/, "", line) }
      length(line) > 66 && (substr(line, 65, 2) == "  " || substr(line, 65, 2) == " *") && substr(line, 67) == n { print substr(line, 1, 64) }' "$dir/SHA256SUMS")
    [ -n "$expected" ] || fail "$name is not listed in SHA256SUMS."
    [ "$(printf '%s\n' "$expected" | wc -l | tr -d ' ')" = 1 ] || fail "$name is listed more than once in SHA256SUMS."
    actual=$($hasher "$path" | cut -d ' ' -f 1) || fail "$name could not be hashed."
    [ "$actual" = "$expected" ] || fail "$name does not match its SHA-256 in SHA256SUMS. Do not use it."
    checked=$((checked + 1))
  done
  [ "$checked" -gt 0 ] || fail "$dir holds no file to check besides SHA256SUMS and SHA256SUMS.asc."
  # A download cut short checks clean on what arrived, so every name the list holds must be there too.
  missing=$(printf '%s\n' "$listed" | while IFS= read -r name; do [ -f "$dir/$name" ] || printf '%s ' "$name"; done)
  [ -z "$missing" ] || fail "SHA256SUMS lists files that are not in $dir: ${missing% }"
fi

echo OK
