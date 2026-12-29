# Installation

Scratchsmith is **Linux only** (amd64/arm64). It stages a Linux rootfs, so it does not run
on macOS or native Windows. Use a Linux container or WSL2 there.

## One-line install

Downloads the release binary, checks it against `checksums.txt`, and installs it to `~/.local/bin` (or
`/usr/local/bin` as root). If `cosign` is installed, it also checks the signature of `checksums.txt`:

```sh
curl -fsSL https://raw.githubusercontent.com/schubydoo/scratchsmith/main/install.sh | bash
```

Piping to `bash` runs [`install.sh`](https://github.com/schubydoo/scratchsmith/blob/main/install.sh).
You can read it first. The script needs `tar`, `sha256sum`, and `curl` or `wget`. If the install
directory exists and you cannot write to it, the script uses `sudo`. It then runs
`scratchsmith --version`. If the directory is not on your `PATH`, the script warns.

Then pack a first program with the [Quick start](usage.md#quick-start).

If you set `BIN_DIR` to a directory that does not exist, the script makes it without `sudo`. If
you have no permission to make it, make the directory yourself first.

Without `VERSION`, it finds the latest release from the github.com release
page, not the GitHub API. So the limit of the API on anonymous calls does not stop it on a shared
network.

The `VERSION` and `BIN_DIR` env vars override the tag and install directory. `VERSION` takes the
tag with or without its leading `v`, for example:

```sh
curl -fsSL https://raw.githubusercontent.com/schubydoo/scratchsmith/main/install.sh | VERSION=v2.2.0 bash
```

In CI, take the script from the tag of the same release, not from `main`. Then a later change to
the script cannot change what the job runs:

```sh
curl -fsSL https://raw.githubusercontent.com/schubydoo/scratchsmith/v2.2.0/install.sh | VERSION=v2.2.0 bash
```

The signature check works as follows:

- Without cosign, the script warns and verifies only the SHA-256.
- With cosign installed, a missing signature bundle stops the install. The
  `INSECURE_ALLOW_MISSING_SIGNATURE=1` env var installs anyway and verifies only the SHA-256.
- A signature that fails to verify still stops the install. If `TUF_MIRROR` or `TUF_ROOT` is set, and
  does not work or serves another Sigstore, a good release fails too, and the script names the variable.
  The same holds for a mirror from `cosign initialize --mirror`: the script names the file that has it.

If a download stalls for 30 seconds, the script stops with an error. It does not retry. That limit
needs curl, or a wget that takes `-T`. A BusyBox wget that was built with no timeout feature can
still hang.

To uninstall, pass `--uninstall`:

```sh
curl -fsSL https://raw.githubusercontent.com/schubydoo/scratchsmith/main/install.sh | bash -s -- --uninstall
```

`--uninstall` removes one binary: the first it finds in `$BIN_DIR`, on `PATH`, in
`/usr/local/bin` or in `~/.local/bin`. If it cannot write to that directory, it uses `sudo`.
To remove a second copy, run it again, or set `BIN_DIR` to the directory of that copy.

## Homebrew

```sh
brew install schubydoo/scratchsmith/scratchsmith
```

## Cargo

Build and install from source with Cargo (Rust **1.96+**):

```sh
cargo install --locked scratchsmith
```

`--locked` builds with the dependency versions the release was tested with. Without it, Cargo
resolves the dependencies fresh and can pick crates that need a newer Rust than 1.96.

## Release binary

Download a release binary, Linux **amd64** or **arm64**, from the
[latest release](https://github.com/schubydoo/scratchsmith/releases/latest). Verify the signature
and provenance first (see [Verifying releases](verifying.md)):

```sh
tar -xzf scratchsmith-*-linux-amd64.tar.gz   # or -linux-arm64
./scratchsmith-*/scratchsmith --version
```

## Container image

Pull the signed image:

```sh
docker pull ghcr.io/schubydoo/scratchsmith:latest
```

From v2.7.0 on, each release is also on Docker Hub, as `docker.io/scratchsmith/scratchsmith`. It has
the same tags and the same digests. A release reaches GHCR first.

`:latest` is a minimal `FROM scratch` image. It runs every subcommand that needs no external
tool, `index` included. It has none of the tools that `pack` can need, so `pack` works there
[only in simple cases](ci.md#run-pack-in-a-container-the-toolbox-image), such as a static program with
`--oci-archive`. To run `pack` inside a container, pull the **`:toolbox`** image instead (Wolfi base +
the tools `pack` uses, without Go, so not `pack go`). The
[toolbox section in CI and automation](ci.md#run-pack-in-a-container-the-toolbox-image) lists which
subcommands run where.

To pin a release, use `:X.Y.Z` or `:X.Y` (for example `:2.2.0` or `:2.2`). The toolbox
equivalents are `:X.Y.Z-toolbox` and `:X.Y-toolbox`. There is no major-only tag. A pre-release
such as `2.6.0-rc.1` gets only its own tags (`:2.6.0-rc.1`, `:2.6.0-rc.1-toolbox`), never
`:latest`, `:X.Y`, `:toolbox` or `:X.Y-toolbox`. Both images are multi-arch (amd64 and arm64) and signed. Verify
them with the `cosign verify` command in [Verifying releases](verifying.md), which also covers
[the toolbox tags](verifying.md#the-toolbox-image).

## Build from source

Rust **1.96+**:

```sh
git clone https://github.com/schubydoo/scratchsmith
cd scratchsmith
cargo build --release
# binary at target/release/scratchsmith
```

Run `scratchsmith doctor` to see which optional external tools (syft, strip, tini, …) are present.
It also checks for `go`, which `pack go` uses to build a Go program from its module. It checks
for `gcc` too, the C compiler that `pack go --cgo` runs on the program's cgo code, Go's own
included. If `CC`
names another compiler, `pack go --cgo` runs that one instead, but `doctor` checks only `gcc`.

[Tools that some flags need](reference.md#tools-that-some-flags-need) says which flag needs which tool.

`doctor` exits `0` whatever tools are missing, so it cannot gate a CI job. A failed write of its
report to standard output exits `1` (see [When output cannot be
written](reference.md#when-output-cannot-be-written)). Each row starts with `ok`, `warn` or `MISS`.
`warn` means that the tool is present but cannot do all of its job on this host. `MISS` means that
the tool was not found, or that its version command failed. A `tini` whose version command fails
shows `version unknown` and its path instead. `doctor` looks for each tool where `pack`
does: on your `PATH`, for `ldconfig` then also in `/usr/sbin` and `/sbin`, and for `tini` only in
[its fixed places](configure-image.md#add-an-init). Each command that `doctor` runs (a version
command, or `rpmdb --help`) gets 5 seconds. A tool that does not answer in time is stopped, with
every process in its group, and gets a `warn` row that says so. The report then goes on to the next tool.

## Shell completions

Generate a script for your shell and put it where the shell looks. For zsh, the directory must
also be on `$fpath`.

```sh
# bash
scratchsmith --completions bash | sudo tee /etc/bash_completion.d/scratchsmith

# zsh
mkdir -p ~/.zfunc
scratchsmith --completions zsh > ~/.zfunc/_scratchsmith

# fish
mkdir -p ~/.config/fish/completions
scratchsmith --completions fish > ~/.config/fish/completions/scratchsmith.fish
```

`--completions` runs alone. With a subcommand, it exits `2`.
