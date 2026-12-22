---
default: patch
---

#### Six JSON warnings escape control and bidi characters in the values they show

The `warnings` list of `--format json` held a locale name, and an ignored `GOOS`, `GOARCH`, `GOFLAGS` or `GOTOOLCHAIN` of `pack go`, as given. A newline or a terminal escape in such a value could forge a line when a script printed the warning. It is now escaped, as the text report already did. Any other value reads as before.
