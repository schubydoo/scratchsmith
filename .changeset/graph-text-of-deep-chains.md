---
default: patch
---

#### Keep the text of `graph` small for a very deep chain of libraries

The indentation of the `graph` text grew with the depth, so a chain of 8,000 libraries gave 129 MB. Now a tree has 64 levels at most, and what a library at the last level needs is in a new tree below, which starts with `continued: `. The text of a program with fewer levels does not change, and neither does `--format json`.
