---
default: patch
---

#### `--verbose` says why `--push` uploads a blob

`pack --push` asks the registry for each blob before it uploads it, and skips a blob that the
registry already has. Through 2.6.2, a failed check uploaded the blob with no trace, so a push
with a login that cannot pull never skipped a blob and gave no reason. Now `--verbose` prints
one line for each blob: whether the registry has it, or why the check failed.
