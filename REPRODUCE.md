# Reproducing a release binary

Each release binary can be rebuilt from its tag, byte for byte. The
[`reproduce`](.github/workflows/reproduce.yml) workflow does this for every release: it rebuilds
both binaries from the tag and compares them with the ones in the published tarballs. This page
shows how to run the same check yourself.

It covers v2.2.0 and later, the releases built with `.github/actions/release-build`.
v2.1.0 and older can't be rebuilt this way.

## What matches, and what doesn't

The **binary** inside each tarball (`scratchsmith-v<ver>-linux-<arch>/scratchsmith`) is
reproducible. The tarball itself is not, because `tar` records file times. So compare the binary,
and check the tarball you downloaded with `checksums.txt` (see [Verifying releases](docs/verifying.md)).

CI rebuilds on an x86_64 Linux host, for both targets (arm64 is cross-compiled with zig). That is
the setup this page describes.

## What you need

An x86_64 Linux machine with `git`, [rustup](https://rustup.rs) and the GNU coreutils (the build
script uses GNU `realpath` and `sha256sum`). macOS and Windows aren't covered.

The exact versions are part of the recipe. Read them from
`.github/actions/release-build/action.yml` **at the release tag**. After v2.7.1, the zig version and
the SHA-256 of its tarballs are in `.github/actions/install-zig/action.yml`:

```sh
git clone https://github.com/schubydoo/scratchsmith
cd scratchsmith
git checkout v<ver>
grep -rhsE '^ +(toolchain|version|ZIG_[A-Z0-9_]+): |cargo-zigbuild@' \
  .github/actions/release-build .github/actions/install-zig
```

Install those three:

- **Rust**, with both musl targets:
  `rustup toolchain install <rust> --profile minimal --target x86_64-unknown-linux-musl --target aarch64-unknown-linux-musl`
- **zig**, from [ziglang.org/download](https://ziglang.org/download/), on your `PATH`. If the tag has
  a `ZIG_SHA256_X86_64`, compare it with the `sha256sum` of the tarball before you unpack it.
- **cargo-zigbuild**: `cargo install --locked cargo-zigbuild --version <cargo-zigbuild>`

## Build

For v2.6.4 and older, run this first, in the same shell. The script at those tags does not tell
cargo-zigbuild which zig to use (see [Compare](#compare)):

```sh
export CARGO_ZIGBUILD_ZIG_COMMAND="$(realpath "$(dirname "$(command -v zig)")")/zig"
```

For v2.9.1 and older, also give cargo-zigbuild its own cache folder. The script at those tags shares
one with every other cargo-zigbuild build of your user, and a build with another zig at the same time
can change the linker:

```sh
mkdir -p "$HOME/.cache"
export CARGO_ZIGBUILD_CACHE_DIR="$(mktemp -d -p "$HOME/.cache")"
```

From the clean checkout of the tag:

```sh
RUSTUP_TOOLCHAIN=<rust> scripts/build-release-binary.sh x86_64-unknown-linux-musl
RUSTUP_TOOLCHAIN=<rust> scripts/build-release-binary.sh aarch64-unknown-linux-musl
```

The script is the one the release uses. It builds with `--locked`, prints the tool versions and
the binary's SHA-256, and remaps your `CARGO_HOME` out of the binary, so where you build doesn't
change the bytes. It also overrides any `rustflags` in your Cargo config, but not a `[profile.release]` table there or a
`CARGO_PROFILE_RELEASE_*` variable. Build without either.

## Compare

Download the tarball and `checksums.txt` from the release, then:

```sh
sha256sum -c --ignore-missing checksums.txt
tar -xzf scratchsmith-v<ver>-linux-amd64.tar.gz
cmp scratchsmith-v<ver>-linux-amd64/scratchsmith target/x86_64-unknown-linux-musl/release/scratchsmith \
  && echo "identical"
```

Do the same for `linux-arm64` with `target/aarch64-unknown-linux-musl/release/scratchsmith`.

If the bytes differ, check the versions first: `rustc -V`, the zig version and
`cargo-zigbuild --version` from the script's output must match the ones pinned at the tag. If they
match and the bytes still differ, please [open an issue](https://github.com/schubydoo/scratchsmith/issues).

cargo-zigbuild looks for the `ziglang` Python package (`python3 -m ziglang`) before the zig on
your `PATH`. So on a host that has that package, it can link with another zig. Up to v2.6.4, the
script then printed the version of the zig on `PATH`, not the one in use. The script now sets
`CARGO_ZIGBUILD_ZIG_COMMAND` to the zig on your `PATH`, and prints that zig's path and version. To
use another zig, set `CARGO_ZIGBUILD_ZIG_COMMAND` to its path yourself. If that path is not an
executable file, the script stops. It also stops if
the binary does not name the linker of that zig.
