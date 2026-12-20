---
default: patch
---

#### The linked-name entrypoint warning fits `--no-build`, and gives no command for a name that cannot be pasted

Through 2.6.3, the warning for a binary named by a link said "the image runs" its real path. It said so under `--no-build --output` too, where no image is built. There it now names the staged entrypoint and the entrypoint for the image you build from the tree. A name with a byte that is not UTF-8 or a character that breaks a line cannot be pasted, so it no longer gets a command: the warning gives the fix in words.
