---
default: minor
---

#### Judge an added link by where it leads in the image

`--symlinks copy-unsafe` and `skip-unsafe` judged a link of `--add-file` by the text of its target. For a target with a `..` after another link, or a `/` after a file, that could be wrong. In 2.7.7, the image could hold a link that led to nothing, or a copy or nothing in place of a link that works. Now the link is kept if it leads to something in the image, and else copied or skipped. The program can then open another file, and `--max-size`, `--scan-fail-on` or `--smoke` can fail a pack that passed before (exit `1`). `--scan-fail-on` also fails if a newly kept link needs a second tree and `$TMPDIR` has no room for it. If the right result is not possible, the old one stays and `pack` warns. `preserve` now also warns about a link that leads to nothing because of a `/` after a file.
