#!/usr/bin/env bash
# Test verify-release-tarballs.sh with the files of a real release: once as they are, and once for
# each way that they can be wrong. Each refusal must name its cause.
#
#   gh release download v2.7.5 --repo schubydoo/scratchsmith --dir <dir>
#   scripts/test-verify-release-tarballs.sh v2.7.5 <dir>
#
# It changes only copies of <dir>. Needs cosign and the network.
set -euo pipefail

[ "$#" -eq 2 ] || { echo "usage: test-verify-release-tarballs.sh <tag> <dir>"; exit 2; }
tag="$1"
release="$(cd "$2" && pwd)"
check="$(cd "$(dirname "$0")" && pwd)/verify-release-tarballs.sh"
work="$(mktemp -d)"
trap 'rm -rf "${work:?}"' EXIT
amd64="scratchsmith-$tag-linux-amd64.tar.gz"

# want <case> <exit code> <text the output must hold> [VAR=value]
# It checks the copy in $work/files, and then makes a fresh one for the next case.
want() {
  local rc=0 out
  out="$(env "${@:4}" "$check" "$tag" "$work/files" 2>&1)" || rc=$?
  if [ "$rc" -ne "$2" ] || ! grep -qF -- "$3" <<<"$out"; then
    echo "$out"
    echo "::error::$1: got exit $rc, want $2 and the text '$3'"
    exit 1
  fi
  echo "ok: $1 (exit $rc)"
  fresh
}
fresh() {
  rm -rf "${work:?}/files"
  cp -r "$release" "$work/files"
}
relist() { (cd "$work/files" && sha256sum scratchsmith-* > checksums.txt); }

fresh
want "the files of $tag" 0 "verified 2 tarballs of $tag"

echo x >> "$work/files/$amd64"
want "a changed tarball" 1 "the tarballs are not exactly the ones that checksums.txt lists"

echo x >> "$work/files/$amd64"
relist
want "a changed tarball that checksums.txt lists" 1 "the signature is not for this checksums.txt"

rm "$work/files/$amd64"
want "a missing tarball" 1 "expected the files"

rm "$work/files/checksums.txt.sigstore.json"
want "a missing signature" 1 "the release files hold no checksums.txt.sigstore.json"

want "a signature by another repository" 1 "signed, but not by the release workflow on main" \
  GITHUB_REPOSITORY=someone/scratchsmith

# An outage: no proxy answers there, and cosign has no stored trust root.
want "no network" 1 "cosign could not check the signature" \
  HTTPS_PROXY=http://127.0.0.1:1 TUF_ROOT="$work/tuf"

# All that the script needs before it looks for cosign.
mkdir "$work/bin"
for tool in bash env; do ln -s "$(command -v "$tool")" "$work/bin/"; done
want "no cosign" 1 "cosign is not installed" PATH="$work/bin"
