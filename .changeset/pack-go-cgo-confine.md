---
default: minor
---

#### `pack go --cgo-confine` limits what a cgo build can read

The C code of a Go module can copy any file you can read into the image. With `--cgo --cgo-confine`, or `cgo-confine = true` in `[fetch]`, the build reads little more than the system's folders such as `/usr`, the Go root and the module cache. It writes only its own temporary directory and `/dev/null`, and cannot connect out over plain TCP. It gets few of your environment variables, so no `GITHUB_TOKEN` or cloud key. It needs Linux 6.7 or later with Landlock on, and exits `1` without it. See [Build with cgo](https://schubydoo.github.io/scratchsmith/latest/usage/#build-with-cgo) for what it does not stop.
