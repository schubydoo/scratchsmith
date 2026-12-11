---
default: security
---

#### `--upx` with `--scan-fail-on` is refused for a Go program

A Go program keeps the list of modules it was built from inside the program, and syft and grype
cannot read that list once UPX has compressed it. A `--scan-fail-on` gate on such a pack never
counted the program's modules, so it passed whatever vulnerabilities they held. `pack` now
refuses `--upx` (or `upx = true`) together with `--scan-fail-on` (or `scan-fail-on`) for a Go
program, and exits `2`. It tells a Go program by the build info that the Go linker writes into
it, also when the program is stripped, and refuses `pack go` before the build. Such a gate could
never fail on the program's own modules, so no working gate depends on the pair, and COMPATIBILITY.md's security exception now names such a flag pair. For any other
program the pair still packs, with a deprecation warning, and 3.0 refuses it. Drop `--upx`, or
run the gate on a pack without it. See [Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#refused-without-a-deprecation-cycle).
