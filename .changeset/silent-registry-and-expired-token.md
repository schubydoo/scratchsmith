---
default: patch
---

#### A warning about a silent registry, and a new token when one expires

When a registry sends and takes no data for 60 seconds, `--push`, `index` and `verify` now print a warning that names it, and go on waiting as before. The exception is the first request with a stored login, which still fails after 60 seconds. A slow upload that still moves gives no warning. When a token expires during a long push, scratchsmith now gets a new one the same way and sends the refused request again, where the push failed with a `401` before.
