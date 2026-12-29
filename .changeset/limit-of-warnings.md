---
default: patch
---

#### Limit how much one kind of warning prints

Files with very many or very long entries could make `pack` and `graph` print hundreds of megabytes of warnings. Now stderr gets about 256 KiB of one kind of warning or note, and one more line says how many are left out. The warnings of a normal program do not change, and the fields of `graph --format json` still hold every one.
