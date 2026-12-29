#!/usr/bin/env bash
# Scratchsmith installer. Downloads the signed release binary for Linux (amd64/arm64),
# verifies it against the cosign-signed checksums.txt, and installs it.
#
#   curl -fsSL https://raw.githubusercontent.com/schubydoo/scratchsmith/main/install.sh | bash
#
# Env overrides:
#   VERSION   release tag to install (default: latest), e.g. VERSION=v1.0.0 or VERSION=1.0.0
#   BIN_DIR   install directory (default: /usr/local/bin as root, else ~/.local/bin)
#   INSECURE_ALLOW_MISSING_SIGNATURE=1  install even if the cosign signature bundle cannot
#             be fetched (SHA-256 only; a failed signature check still aborts)
#
# Scratchsmith is LINUX-ONLY: it stages a Linux rootfs (Unix symlinks + mode bits, and for
# glibc host NSS/ld.so.cache and `ldconfig`), so it does not run on macOS or native Windows. On
# those, run it inside a Linux container or WSL2.
set -euo pipefail

REPO="schubydoo/scratchsmith"
TOOL="scratchsmith"

# --- output helpers ----------------------------------------------------------
if [ -t 1 ]; then
  B=$'\033[1m'; G=$'\033[32m'; Y=$'\033[33m'; R=$'\033[31m'; N=$'\033[0m'
else
  B=""; G=""; Y=""; R=""; N=""
fi
info() { printf '%s[info]%s %s\n' "$B" "$N" "$*"; }
ok()   { printf '%s[ ok ]%s %s\n' "$G" "$N" "$*"; }
warn() { printf '%s[warn]%s %s\n' "$Y" "$N" "$*" >&2; }
die()  { printf '%s[fail]%s %s\n' "$R" "$N" "$*" >&2; exit 1; }

have() { command -v "$1" >/dev/null 2>&1; }

usage() {
  cat <<EOF
Scratchsmith installer.

  (no argument)   download, verify, and install the latest release
  --uninstall     remove an installed scratchsmith binary
  --help          show this message

Env: VERSION=vX.Y.Z (tag to install), BIN_DIR=/path (install / lookup directory).
     INSECURE_ALLOW_MISSING_SIGNATURE=1 (install without the cosign signature bundle; SHA-256 only).

  install:   curl -fsSL https://raw.githubusercontent.com/${REPO}/main/install.sh | bash
  uninstall: curl -fsSL https://raw.githubusercontent.com/${REPO}/main/install.sh | bash -s -- --uninstall
EOF
}

# Remove an installed binary. install.sh only ever places the binary (not completions
# or config), so uninstall removes exactly that. Looks in BIN_DIR, then PATH, then the
# two default directories.
uninstall() {
  target=""
  if [ -n "${BIN_DIR:-}" ] && [ -x "${BIN_DIR}/${TOOL}" ]; then
    target="${BIN_DIR}/${TOOL}"
  elif have "$TOOL"; then
    target="$(command -v "$TOOL")"
  else
    for d in /usr/local/bin "$HOME/.local/bin"; do
      if [ -x "${d}/${TOOL}" ]; then
        target="${d}/${TOOL}"
        break
      fi
    done
  fi
  [ -n "$target" ] || die "no ${TOOL} install found (checked \$BIN_DIR, PATH, /usr/local/bin, ~/.local/bin)"
  info "removing ${target}…"
  if [ -w "$(dirname "$target")" ]; then
    rm -f "$target"
  elif have sudo; then
    sudo rm -f "$target"
  else
    die "no write access to $(dirname "$target") and no sudo; remove ${target} manually"
  fi
  ok "uninstalled ${TOOL} (removed ${target})"
}

case "${1:-}" in
  --uninstall | uninstall) uninstall; exit 0 ;;
  --help | -h | help) usage; exit 0 ;;
  "") : ;;
  *) die "unknown argument '$1'; use --uninstall, --help, or no argument to install" ;;
esac

# --- platform ----------------------------------------------------------------
os="$(uname -s)"
[ "$os" = "Linux" ] || die "Scratchsmith is Linux-only (it stages a Linux rootfs); detected '$os'. On macOS/Windows, run it inside a Linux container or WSL2."

case "$(uname -m)" in
  x86_64 | amd64) arch="amd64" ;;
  aarch64 | arm64) arch="arm64" ;;
  *) die "unsupported architecture '$(uname -m)' (scratchsmith ships linux amd64 and arm64)" ;;
esac

# --- prerequisites -----------------------------------------------------------
have tar || die "need 'tar' to extract the release"
have sha256sum || die "need 'sha256sum' to verify the download"
# Give up on a connection that stalls for 30s, so a dead network reaches the `die` below
# instead of hanging with no output. A stall limit, not a total cap: a slow link still finishes.
# One attempt with either tool (GNU wget defaults to 20). BusyBox wget takes `-T` and `-t` too,
# but a build without its timeout feature drops `-T`, so the old hang stays possible there.
if have curl; then
  download() { curl -fsSL --connect-timeout 30 --speed-time 30 --speed-limit 1 "$1" -o "$2"; }
  # The address a page redirects to, from a HEAD request that follows every redirect.
  final_url() {
    curl -fsSLI --connect-timeout 30 --speed-time 30 --speed-limit 1 -o /dev/null \
      -w '%{url_effective}' "$1"
  }
elif have wget; then
  # `wget -q` hides why a fetch failed (a 404, a proxy, no network), and BusyBox wget has no
  # mode that keeps errors only. Hold the log and print its last lines when wget fails.
  wget_or_say() {
    local log
    { log="$(wget -T 30 -t 1 "$@" 2>&1 1>&3 3>&-)"; } 3>&1 && return 0
    printf '%s\n' "$log" | tail -n 3 >&2
    return 1
  }
  download() { wget_or_say -O "$2" "$1"; }
  # wget has no option that prints the final address, so read the last Location header that
  # `-S` prints while `--spider` follows the redirects.
  final_url() {
    local log
    if ! log="$(wget -T 30 -t 1 -S --spider "$1" 2>&1)"; then
      printf '%s\n' "$log" | tail -n 3 >&2
      return 1
    fi
    awk 'tolower($1) == "location:" { url = $2 } END { print url }' <<<"$log"
  }
else
  die "need 'curl' or 'wget' to download the release"
fi

# --- resolve the version -----------------------------------------------------
tag="${VERSION:-}"
if [ -z "$tag" ]; then
  info "resolving the latest release…"
  # The release page redirects to /releases/tag/<tag>. Unlike the REST API, it has no limit of
  # 60 calls an hour per address, which a shared runner or office network can use up.
  latest="$(final_url "https://github.com/${REPO}/releases/latest")" \
    || die "could not ask GitHub for the latest release; set VERSION=vX.Y.Z"
  tag="${latest##*/releases/tag/}"
  [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] \
    || die "could not resolve the latest release tag; set VERSION=vX.Y.Z"
fi
tag="v${tag#v}" # accept VERSION=X.Y.Z too; release tags and tarball names carry the v
base="https://github.com/${REPO}/releases/download/${tag}"
tarball="scratchsmith-${tag}-linux-${arch}.tar.gz"

# --- download + verify -------------------------------------------------------
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

info "downloading ${tarball} (${tag})…"
download "${base}/${tarball}" "${tmp}/${tarball}" || die "download failed: ${base}/${tarball}"
download "${base}/checksums.txt" "${tmp}/checksums.txt" || die "could not fetch checksums.txt"

info "verifying the SHA-256 against the release checksums…"
( cd "$tmp" && grep " ${tarball}\$" checksums.txt | sha256sum -c - ) \
  || die "checksum verification failed for ${tarball}"
ok "checksum verified"

# Verify the checksums file is itself cosign-signed by the release workflow. A SHA-256
# match alone is no protection against a tampered mirror — an attacker who swaps the
# tarball swaps checksums.txt to match — so the cosign signature is the real check, and a
# verification FAILURE aborts (it is not a warning). A genuinely absent cosign is a
# documented degradation to checksum-only. A missing bundle also aborts: the attacker who
# swaps the tarball can just as well withhold it. INSECURE_ALLOW_MISSING_SIGNATURE=1 opts out.
if ! have cosign; then
  warn "cosign not installed — verified the SHA-256 only. Install cosign to also verify the signature on checksums.txt (for provenance, see docs/verifying.md)."
elif ! download "${base}/checksums.txt.sigstore.json" "${tmp}/checksums.txt.sigstore.json"; then
  [ "${INSECURE_ALLOW_MISSING_SIGNATURE:-}" = "1" ] \
    || die "could not fetch the cosign signature bundle (checksums.txt.sigstore.json) — refusing to install an unverified binary. Re-download, or (at your own risk) set INSECURE_ALLOW_MISSING_SIGNATURE=1 to fall back to checksum-only."
  warn "could not fetch the cosign signature bundle (checksums.txt.sigstore.json) — INSECURE_ALLOW_MISSING_SIGNATURE=1 is set, so verified the SHA-256 only."
# cosign reads each option that is not on its command line from COSIGN_<OPTION>, and trust roots
# from SIGSTORE_*. A job sets those for its own signing. Here they would break or weaken the check.
# COSIGN_TRUSTED_ROOT stays: a host that cannot reach Sigstore's TUF server needs it. cosign 2.4.1
# does not detect the bundle format, and a version without that option ignores the variable.
elif ( cd "$tmp" && for v in "${!COSIGN_@}" "${!SIGSTORE_@}"; do
          [ "$v" = COSIGN_TRUSTED_ROOT ] || unset "$v"
        done && COSIGN_NEW_BUNDLE_FORMAT=true cosign verify-blob checksums.txt \
        --bundle checksums.txt.sigstore.json \
        --certificate-identity-regexp "^https://github\.com/${REPO}/\.github/workflows/knope-release\.yml@refs/heads/main$" \
        --certificate-oidc-issuer https://token.actions.githubusercontent.com >/dev/null 2>&1 ); then
  ok "cosign signature verified"
else
  # cosign gets Sigstore's trust roots through these. They stay: an offline host can need them.
  for v in TUF_MIRROR TUF_ROOT; do
    [ -z "${!v:-}" ] || warn "${v} is set, and cosign gets Sigstore's trust roots through it. If it does not work, or serves another Sigstore, a good release fails this check too. Then unset it for this install."
  done
  # `cosign initialize --mirror` keeps the mirror here, and both variables come before it.
  remote="${HOME:-}/.sigstore/root/remote.json"
  if [ -z "${TUF_MIRROR:-}${TUF_ROOT:-}" ] && [ -f "$remote" ] && ! grep -qF tuf-repo-cdn.sigstore.dev "$remote"; then
    warn "${remote} names a Sigstore mirror, and cosign gets Sigstore's trust roots through it. If it does not work, or serves another Sigstore, a good release fails this check too. Then set TUF_ROOT to an empty folder for this install."
  fi
  die "cosign signature verification FAILED for checksums.txt — refusing to install a possibly-tampered binary. Re-download, or (at your own risk) uninstall cosign to fall back to checksum-only."
fi

# --- install -----------------------------------------------------------------
tar -xzf "${tmp}/${tarball}" -C "$tmp"
src="${tmp}/scratchsmith-${tag}-linux-${arch}/${TOOL}"
[ -f "$src" ] || die "unexpected archive layout: ${src} not found"

if [ "$(id -u)" = "0" ]; then
  bin_dir="${BIN_DIR:-/usr/local/bin}"
else
  bin_dir="${BIN_DIR:-$HOME/.local/bin}"
fi
mkdir -p "$bin_dir"

if [ -w "$bin_dir" ]; then
  install -m 0755 "$src" "${bin_dir}/${TOOL}"
elif have sudo; then
  sudo install -m 0755 "$src" "${bin_dir}/${TOOL}"
else
  die "no write access to ${bin_dir} and no sudo; set BIN_DIR to a writable directory"
fi
ok "installed ${TOOL} ${tag} to ${bin_dir}/${TOOL}"

# --- verify + PATH note ------------------------------------------------------
"${bin_dir}/${TOOL}" --version >/dev/null 2>&1 || die "installed binary did not run: ${bin_dir}/${TOOL} --version failed"
case ":${PATH}:" in
  *":${bin_dir}:"*) : ;;
  *) warn "${bin_dir} is not on your PATH — add it, e.g.: export PATH=\"${bin_dir}:\$PATH\"" ;;
esac
ok "Installation complete! Run 'scratchsmith doctor' to check optional tools."
