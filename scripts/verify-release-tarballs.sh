#!/usr/bin/env bash
# Check the two release tarballs before release.yml builds them into signed images. The composite
# action release-image-setup runs this for both image jobs.
#
#   gh release download v2.7.0 --repo schubydoo/scratchsmith --dir <dir>
#   scripts/verify-release-tarballs.sh v2.7.0 <dir>
#
# It exits 0 only if the release workflow on main signed checksums.txt, and the tarballs in <dir>
# and the tarballs in checksums.txt are the same two files, amd64 and arm64 of <tag>. Other files
# in <dir> do not matter. Needs cosign. scripts/test-verify-release-tarballs.sh tests it.
set -euo pipefail
export LC_ALL=C # one sort order for the glob

fail() { echo "::error::verify-release-tarballs: $1"; exit 1; }

[ "$#" -eq 2 ] || fail "usage: verify-release-tarballs.sh <tag> <dir>"
tag="$1"
REPO="${GITHUB_REPOSITORY:-schubydoo/scratchsmith}"
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || fail "'$tag' is not a release tag"
cd "$2"

# The names hold the tag, so the signed files of another release fail too.
want="scratchsmith-$tag-linux-amd64.tar.gz scratchsmith-$tag-linux-arm64.tar.gz"
shopt -s nullglob
tarballs=(scratchsmith-*.tar.gz)
[ "${tarballs[*]}" = "$want" ] || fail "expected the files '$want', found '${tarballs[*]}'"

for file in checksums.txt checksums.txt.sigstore.json; do
  [ -f "$file" ] || fail "the release files hold no $file"
done
command -v cosign >/dev/null || fail "cosign is not installed"

# The signature first: the hashes mean nothing before it. The identity is the one that
# docs/verifying.md gives, and tests/release_signer.rs checks the pattern.
rc=0
said="$(cosign verify-blob checksums.txt \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp "^https://github\.com/${REPO}/\.github/workflows/knope-release\.yml@refs/heads/main$" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com 2>&1)" || rc=$?
echo "$said"
if [ "$rc" -ne 0 ]; then
  # cosign exits 1 for each cause, so only its text tells them apart. An unknown text fails too.
  case "$said" in
    *"failed to verify certificate identity"*)
      fail "checksums.txt is signed, but not by the release workflow on main" ;;
    *"failed to verify signature"*)
      fail "the signature is not for this checksums.txt: the file or its bundle was changed" ;;
    *) fail "cosign could not check the signature of checksums.txt (its message is above)" ;;
  esac
fi

# Compare whole lists. `sha256sum -c` skips a file that has no line, and with --ignore-missing
# a line that has no file.
sha256sum "${tarballs[@]}" | diff - <(grep '\.tar\.gz$' checksums.txt) \
  || fail "the tarballs are not exactly the ones that checksums.txt lists"
echo "verified ${#tarballs[@]} tarballs of $tag: ${tarballs[*]}"
