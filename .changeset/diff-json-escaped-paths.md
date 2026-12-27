---
default: minor
---

#### Tell two paths with the same text apart in the `diff` report

`diff` escapes a file name that is not valid UTF-8, so the byte `0xff` reads as `\xff`. A file whose real name has that text then got the same `path`. `diff --format json` has a new list, `escaped_paths`, that names each escaped path by its list (`field`) and its place there (`index`). A path that it does not name is the file name itself. The paths and the text output do not change.
