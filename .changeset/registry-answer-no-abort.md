---
default: patch
---

#### A broken registry answer no longer aborts `--push`, `index` or `verify`

Up to 2.7.2, a token with a control character stopped `--push`, `index` and `verify` with an abort and exit code `134`. So did an upload address that is not a URL, for `--push`. Now they print an error and exit `1`. `--sign` now also refuses to sign when the registry's `Docker-Content-Digest` header names another digest than the manifest that scratchsmith sent.
