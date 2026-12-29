---
default: patch
---

#### Judge rare cases of an added link as the kernel does

A link that `--symlinks` keeps and that needs more than 40 links in one lookup now always gets the warning that it will dangle, and one that needs exactly 40 no longer does. With `skip-unsafe`, two entries can have one place in the image, one of them through a linked directory. Then `pack` could leave out another link that goes through that place and works. It now keeps that link, so a gate on the content of the image, such as `--scan-fail-on`, can give another result.
