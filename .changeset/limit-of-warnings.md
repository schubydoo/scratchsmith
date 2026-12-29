---
default: patch
---

#### Limit how much one kind of warning prints

Files with very many or very long entries could make `pack` and `graph` print hundreds of megabytes of warnings. Now stderr gets about 256 KiB of the lines about one thing, such as libraries of another architecture, and one more line says how many are left out. The warnings of a normal program do not change. In `graph --format json`, the fields `warnings` and `notes` still hold all of their own lines. No field of the `pack` report holds the lines that are left out.
