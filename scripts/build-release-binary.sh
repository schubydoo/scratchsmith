#!/usr/bin/env bash
# Build one static-musl release binary, the same way for the release and for anyone who
# reproduces it (REPRODUCE.md). Usage: scripts/build-release-binary.sh <rust-target>
#
# Run it from a clean checkout of the release tag, with the Rust, zig and cargo-zigbuild
# versions that .github/actions/release-build/action.yml and install-zig/action.yml pin at that tag.
set -euo pipefail

target="${1:?usage: $0 <rust-target>, e.g. x86_64-unknown-linux-musl}"

# Panic locations in dependency crates embed their absolute source path under CARGO_HOME,
# so two machines with different homes would build different bytes. Remap it to a fixed
# prefix. The workspace's own paths are already relative, and aws-lc trims its C paths.
# -s: cargo hands rustc the home as given, so make it absolute without resolving symlinks.
cargo_home="$(realpath -m -s "${CARGO_HOME:-$HOME/.cargo}")"

# RUSTFLAGS wins over every config-file rustflags, so rustflags in a local ~/.cargo/config.toml
# can't change the output. A [profile.release] there still would (REPRODUCE.md says so). CARGO_ENCODED_RUSTFLAGS would win over RUSTFLAGS, so clear it.
unset CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_RUSTFLAGS
export RUSTFLAGS="--remap-path-prefix=${cargo_home}=/cargo"

# cargo-zigbuild tries `python3 -m ziglang` before the zig on PATH, so a host with the ziglang
# Python package would link with that zig instead (TASK-658). Name the zig on PATH, unless the
# caller named one. cargo-zigbuild falls back to its own search when the named path does not
# exist, and build scripts run it from other directories, so make the path absolute and check it.
if [[ -z "${CARGO_ZIGBUILD_ZIG_COMMAND:-}" ]]; then
  CARGO_ZIGBUILD_ZIG_COMMAND="$(command -v zig)" || {
    echo "::error::no zig on PATH" >&2
    exit 1
  }
  unset CARGO_ZIGBUILD_ZIG_COMMAND_ARGS
fi
# No realpath: a zig shim can depend on the name it is called by, and `realpath -s` resolves
# `link/..` as text, which names another file when link is a symlink.
if [[ "$CARGO_ZIGBUILD_ZIG_COMMAND" != /* ]]; then
  CARGO_ZIGBUILD_ZIG_COMMAND="$PWD/$CARGO_ZIGBUILD_ZIG_COMMAND"
fi
if [[ -d "$CARGO_ZIGBUILD_ZIG_COMMAND" || ! -x "$CARGO_ZIGBUILD_ZIG_COMMAND" ]]; then
  echo "::error::CARGO_ZIGBUILD_ZIG_COMMAND=${CARGO_ZIGBUILD_ZIG_COMMAND} is not an executable file" >&2
  exit 1
fi
export CARGO_ZIGBUILD_ZIG_COMMAND

# cargo-zigbuild writes the zig's path into linker wrappers in its cache folder. Another build of the
# same user can rewrite them, and this build could then go on with that build's zig. Give each run
# its own folder. Its new path also makes cargo link again when target/ holds a binary that another
# zig linked. It is under target/, because the wrappers must be executable and /tmp can be noexec.
mkdir -p target
CARGO_ZIGBUILD_CACHE_DIR="$(mktemp -d "$PWD/target/zigbuild-cache.XXXXXXXXXX")"
trap 'rm -rf -- "$CARGO_ZIGBUILD_CACHE_DIR"' EXIT
export CARGO_ZIGBUILD_CACHE_DIR

# Record the toolchain in the log, so a mismatch is easy to spot. The zig version is the one
# cargo-zigbuild uses.
rustc -V
cargo -V
echo "zig: ${CARGO_ZIGBUILD_ZIG_COMMAND} ${CARGO_ZIGBUILD_ZIG_COMMAND_ARGS:-}"
# shellcheck disable=SC2086 # cargo-zigbuild splits the args on whitespace too.
"$CARGO_ZIGBUILD_ZIG_COMMAND" ${CARGO_ZIGBUILD_ZIG_COMMAND_ARGS:-} version
# shellcheck disable=SC2086
lld="$("$CARGO_ZIGBUILD_ZIG_COMMAND" ${CARGO_ZIGBUILD_ZIG_COMMAND_ARGS:-} ld.lld --version)"
lld="${lld% (compatible with *}"
cargo-zigbuild --version

cargo zigbuild --locked --release --target "$target" --bin scratchsmith

bin="target/${target}/release/scratchsmith"
# Fail loud if the remap did not take: an embedded CARGO_HOME path means the bytes depend
# on the build machine.
if grep -qaF "$cargo_home" "$bin"; then
  echo "::error::${bin} still embeds ${cargo_home}; the path remap did not apply" >&2
  exit 1
fi
# The same for the linker: cargo-zigbuild searches for another zig when the named one is gone.
if ! grep -qaF "Linker: $lld" "$bin"; then
  echo "::error::${bin} was not linked by ${lld}, the linker of ${CARGO_ZIGBUILD_ZIG_COMMAND}" >&2
  exit 1
fi
sha256sum "$bin"
