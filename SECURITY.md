# Security Policy

## Supported Versions

Only the **latest** release receives security fixes. There are no backports to earlier
releases.

| Version  | Supported          |
| -------- | ------------------ |
| latest   | :white_check_mark: |
| < latest | :x:                |

## Reporting a Vulnerability

**Do not open a public issue for security vulnerabilities.**

Report privately, either:

- **Preferred:** GitHub's private vulnerability reporting through the **Security** tab →
  *Report a vulnerability*, or
- **Email:** [schuuby@proton.me](mailto:schuuby@proton.me).

### What to include

- The type of vulnerability and its impact
- Affected file paths and a commit/tag/branch reference
- Step-by-step reproduction, and any proof-of-concept you have

### What to expect

- An acknowledgement within a few days (best-effort, because this is a solo, side-project OSS tool)
- Updates as the fix progresses, and a notification once it ships
- Credit in the advisory, on request

## Scope notes

Scratchsmith packs **third-party binaries you provide** into container images. It does
not sandbox or vet those binaries. A malicious input binary produces a malicious image.
Report security-relevant behavior such as the following:

- The resolver stages files outside the intended set, or staging does a path traversal.
- The smoke-run or the hardening lint gives a false "safe" signal.
- `verify` gives a false pass. It accepts a signature or attestation from an identity you did not
  name, or an image that has none.
- A release pipeline produces unsigned/mis-attested artifacts.
- `unpack` extracts image archives you did not build. Report it writing outside the target
  directory (path traversal, a symlink or hardlink escape).
- `unpack` keeps an unsafe tar entry such as a setuid bit.
- `unpack` reads an entry differently from how a container runtime reads it, so the unpacked
  tree is not the image that runs.
- An archive makes `unpack` use more memory, disk or time than
  [its limits](docs/inspect.md#the-limits-of-unpack) allow.
- An ELF makes `pack`, `graph` or `lint` copy more than
  [the name limits](docs/security-changes.md#an-elf-whose-names-exceed-what-any-loader-opens) allow.
- A `--sysroot` pack reads or ships a host file that
  [the rules for paths under the root](docs/platforms.md#how-scratchsmith-reads-paths-under-the-root) and
  [the sysroot section](docs/platforms.md#pack-against-a-sysroot) do not name.
- A `--sysroot` package database makes the host's `rpm` or `dpkg-query` write a file outside its
  private copy.
- A stored username and password goes to anything but the registry itself, when it asks for a scheme
  such as Basic, or a realm (token server) that
  [the login rules](docs/reference.md#logins-and-token-servers) allow. A stored identity token goes to
  anything but such a realm. An access token from a realm goes to anything but the registry itself.
- On GitHub Actions, the runner reads output from scratchsmith or a tool it runs as any workflow
  command.
- On GitHub Actions, the runner reads hook output as a workflow command other than
  `::add-mask::`.
- A file name, tool output or registry answer forges a line of scratchsmith's own output, or
  reaches the terminal as a control sequence.
- `pack --no-build` leaves a setuid, setgid or sticky bit on a file that it stages, or clears one
  without a warning that names the file.
- Another local user can read the staged files of a pack before they are in the `--output`
  directory.
- Another local user who can write to the `--output` directory makes the pack write outside it, or
  changes what the SBOM and the scan read, with no warning that the pack stages in it. An entry of
  your own that they place there, at a name that the pack does not copy, gives only a warning. With
  `--sbom` or `--scan`, the warning says that they do not cover it.

`pack go` downloads a module and runs the host's `go install` on it, so it runs the Go
toolchain on code you named, as you. Only `--cgo-confine` limits that build, from 2.11 also with cgo
off. Without it, also with cgo off, assembly code can read a text file of yours, and parts of it can
reach the build log or the image, so use `pack go` only for a module you trust. Report any of these for `pack go`:

- a version that is not exact and is still built
- a module that the Go checksum database did not check, with no warning in the report
- a `GOOS`, `GOARCH`, `GOFLAGS`, `GOTOOLCHAIN` or `CGO_ENABLED` setting of yours that reaches
  the build
- a program that lands anywhere in the image but `/usr/local/bin/<name>`
- with `--cgo-confine`, a build that runs unconfined, or that passes a limit named in
  [Confine the build](docs/pack-go.md#confine-the-build)

With `--cgo`, the host's C compiler also runs on the build's cgo code: the module's, its
dependencies' and Go's own. It runs within the compiler flags Go lets a module set. Your `CC` and
cgo flag variables (`CGO_CFLAGS`, `CGO_LDFLAGS` and the like, not `CGO_ENABLED`) apply on
purpose. Report any of these for `--cgo`:

- a build that runs host code beyond that compiler scope
- a cgo build that starts without `--cgo` or `cgo = true`

Without `--cgo-confine`, that C code can copy any file you can read into the image, and nothing in
the report, the lint or the SBOM shows it. So use `--cgo` only for a module whose code and
dependencies you would run as you, or build in an account or container that holds no secrets. Your
registry login is such a secret, so write the image with `--oci-archive` there and push it from
elsewhere.

For `--sysroot`, report it too if, with `pack --packages-confine on`, a package tool reads the root's database without
the limit, or passes [a limit that the docs name](docs/platforms.md#limit-where-the-package-tools-can-write).

For `pack github`, report a release file that is opened although its SHA-256 is not the one you
gave, or one that is packed although the check of its signer failed. Also report a `GITHUB_TOKEN`
that reaches a host other than `api.github.com`.

A configuration file with a `[hooks]` table runs its commands on this host, as you, before and
after the pack. Treat a `--config` file like a script: pass only a file you trust, and in CI
not one from a pull request you have not read. With `pack go`, `pack github` or `[fetch]`, a
`post-pack` hook gets the path of a program that someone else may have written. Do not run that program in the
hook, because no option of scratchsmith confines a hook. Report a hook that runs without `--config`, runs
after `--no-hooks` or `enabled = false`, runs through a shell, or runs for a pack that was
refused for its flags or its configuration file. The checks that read the binary or the
`--sysroot` root, such as `--nss` for a dynamic musl binary or `--upx --scan-fail-on` for a Go program,
and the check that the `-o` directory is
empty come after `pre-pack` by design (see
[CI and automation](docs/ci.md#run-your-own-steps-before-and-after-a-pack)).