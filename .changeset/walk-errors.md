---
default: patch
---

#### An error about an unreadable directory escapes its name

When `pack` could not read an entry of the staged files, the error quoted its path as it was. Now a character that breaks or reorders a line is escaped.
