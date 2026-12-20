---
default: patch
---

#### The linked-name entrypoint warning fits `--no-build`

Through 2.6.3, the warning for a binary named by a link said "the image runs" its real path. It said so under `--no-build --output` too, where no image is built. Now it names the staged entrypoint there. Its fix says to make the link the entrypoint of the image you build from the tree.
