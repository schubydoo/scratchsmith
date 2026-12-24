---
default: patch
---

#### A broken registry answer no longer aborts `--push`, `index` or `verify`

Up to 2.7.2, a token with a control character stopped `--push`, `index` and `verify` with an abort and exit code `134`. For `--push`, so did an upload address that is not a URL, if the registry sent it after it refused an upload in parts. Now they print an error and exit `1`. Also, when a registry has its token server on another host and that server refuses a request without a login, a warning now says why. Docker Hub is not affected.
