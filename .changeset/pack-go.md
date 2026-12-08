---
default: minor
---

#### `pack go` builds a Go program from its module and packs it

`scratchsmith pack go <package>@<version>`, or a `[fetch]` table in `scratchsmith.toml`, builds the program with the host's `go install` and packs it like any other binary, at `/usr/local/bin/<name>`; the version must be exact, a semver tag or a Go pseudo-version, and anything else exits `2`. The build runs with cgo off, for Linux on the host's architecture, with `GOFLAGS=-trimpath -mod=readonly` and `GOTOOLCHAIN=local`; a `GOOS`, `GOARCH` or `GOFLAGS` of yours, or a `GOTOOLCHAIN` or `CGO_ENABLED=1` in your environment, is ignored with a warning, and a module the Go checksum database did not check gets a warning too. The image gets `org.opencontainers.image.source` and `org.opencontainers.image.version` labels unless you set them, the SBOM names the module and version, and the JSON report has a new `source` object and a `timings.fetch_ms` field (`null` for a file), which `timings.total_ms` now includes. `doctor` now checks for `go`, `pack go` alone still packs a file named `go`, and `--watch` and the GitHub Action do not build from a source.
