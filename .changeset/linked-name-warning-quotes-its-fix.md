---
default: patch
---

#### The linked-name entrypoint warning quotes the path in its fix

In 2.6.2, when the binary you packed was a link to a file of another name, the warning named the
fix `--symlinks copy-unsafe --entrypoint <path>`, or `--entrypoint <path>` when the image kept the
link, with the path as it was. If the path had a space or a quote, the fix failed when you pasted
it into a shell. Now, if the path needs quotes, the fix quotes it.
