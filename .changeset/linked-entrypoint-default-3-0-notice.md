---
default: deprecated
---

#### The real path as the default entrypoint for a link to another name

3.0 makes the path you name the default entrypoint when it is a link to a file of another name, such as `/usr/bin/id` to `/bin/busybox`. To keep the 2.x result, set `--entrypoint` to the real path. The [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#linked-name-entrypoint) page has the detail.
