---
default: patch
---

#### The linked-name entrypoint warning fits `--no-build` and leaves a non-UTF-8 path unquoted

Through 2.6.3, the warning for a binary named by a link said "the image runs" its real path, also under `--no-build --output`, where no image is built. There it now names the staged entrypoint and the entrypoint to give the image you build from the tree, and says that `--entrypoint` only stops the warning. When a path has a byte that is not UTF-8, the warning shows that byte as U+FFFD, and the fix no longer gets shell quotes as if it pasted. The exit code does not change.
