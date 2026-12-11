---
default: security
---

#### `--deny` and `--require` see every name a library ships under

`--deny` and `--require` now match a library by every name it has in the image: each soname it was asked for, the last part of one that is a path, its own `DT_SONAME`, and its file name. A shared library added with `--add-binary` is in scope too. Before, a binary that named a denied library by a path or by another link, or a denied library added with `--add-binary`, shipped it without failing the pack. Such a pack now fails with exit code 1, and a `--require` of an added library is now met. Your own `--deny` list names that library, so only a pack that shipped a library you had denied is refused.
