---
default: minor
---

#### Fail a script on a whiteout that container runtimes read in different ways

The JSON report of `unpack` has a new field, `whiteouts_ambiguous`. It is `true` when `unpack` warns about such a whiteout, which 2.10.0 showed only on standard error. To fail on it, run `jq -e '.whiteouts_ambiguous == false'` on the report. The warning and the exit code do not change.
