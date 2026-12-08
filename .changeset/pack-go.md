---
default: minor
---

#### `pack go` builds a Go program from its module and packs it

`scratchsmith pack go <package>@<version>`, or a `[fetch]` table in `scratchsmith.toml`, builds the program with the host's `go install` and packs it like any other binary. The version must be exact, a semver tag or a Go pseudo-version, so `latest`, a branch, a partial version, a query and a commit hash exit `2`. The build runs with cgo off, for Linux on the host's architecture, with `GOFLAGS=-trimpath -mod=readonly` and `GOTOOLCHAIN=local`; a `GOOS`, `GOARCH`, `GOFLAGS`, `GOTOOLCHAIN` or `CGO_ENABLED=1` of yours is ignored with a warning, and a module the Go checksum database did not check gets a warning too. The program sits at `/usr/local/bin/<name>`. The image gets `org.opencontainers.image.source` and `org.opencontainers.image.version` labels unless you set them, the SBOM names the module and version, and the JSON report has a new `source` object and a `timings.fetch_ms` field (`null` for a file). `doctor` now checks for `go`. One positional argument is still a file path, so `pack ./go` packs a file named `go`. `--watch` and the GitHub Action do not build from a source.
