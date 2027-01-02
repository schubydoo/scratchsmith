---
default: patch
---

#### A failed `--sign` no longer says that the image is not signed

If cosign fails after the push, `pack --sign` and `index --sign` said that the image or index "was pushed, but it is not signed". That is wrong if an earlier run signed the same digest. The error now says that this pack, or this run of `index`, did not sign it. The exit code stays `1`.
