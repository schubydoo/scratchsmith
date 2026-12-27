---
default: minor
---

#### Keep an added link that works in the image

`--symlinks copy-unsafe` and `skip-unsafe` judged a link of `--add-file` by the text of its target, so a link that works in the image could become a copy, be left out, or fail the pack, mostly with a `..` after another link. Now `pack` keeps such a link, or warns if it cannot. The program can then open another file, and `--scan-fail-on` or `--smoke` can fail a pack that passed before (exit `1`). In each mode that keeps links, `pack` now also warns about a kept link that leads to nothing because of a `/` after a file.
