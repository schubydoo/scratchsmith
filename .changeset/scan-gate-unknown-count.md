---
default: patch
---

#### The message of a failed `--scan-fail-on` gate counts the `unknown` findings

With `--scan-fail-on negligible`, a finding that grype could not rank fails the pack too. The message now ends with `unknown=` and their count. Before, it could say `1 finding(s)` and show only zeros.
