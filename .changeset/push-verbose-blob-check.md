---
default: patch
---

#### `--verbose` says why `--push` uploads a blob

`pack --push` asks the registry for each blob before it uploads it, and skips a blob that the
registry already has. Through 2.6.2, a failed check uploaded the blob with no trace. A push with
a login that cannot pull, an anonymous push to a registry that gives no pull token without a
login, or a push to a registry that does not answer the check (405) never skipped a blob and gave
no reason. Now `--verbose` prints one line for each blob: whether the registry has it, or why the
check failed.
