---
default: patch
---

#### `pack go` reads `GONOSUMDB` and `GOPRIVATE` patterns with spaces as Go does

With `GONOSUMDB='a.com, b.com'`, Go checks `b.com` against the checksum database, because the space is part of the second pattern. Up to 2.6.5, `pack go` dropped the space, warned that nothing had checked `b.com`, and left `go-sumdb` out of `source.verified`. It now reads such a pattern, and one that ends in two slashes, as Go does. Remove the space if you want the module left unchecked.
