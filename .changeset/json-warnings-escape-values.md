---
default: patch
---

#### Eight JSON warnings escape control and bidi characters in the values they show

The `warnings` list of `--format json` held some values as given: a locale name, and for `pack go` an ignored `GOOS`, `GOARCH`, `GOFLAGS` or `GOTOOLCHAIN` and the modules that the Go checksum database did not check. A newline or a terminal escape in such a value could forge a line when a script printed the warning. It is now escaped, as the text report already did. Any other value reads as before.
