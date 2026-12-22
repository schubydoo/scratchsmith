---
default: deprecated
---

#### The real path as the default entrypoint for a link to another name

When the path you name is a link to a file of another name, 3.0 makes that path the default entrypoint. A versioned name, such as `python3` for `python3.13`, and a link to the same name in another directory keep the 2.x default. To keep the 2.x result, set `--entrypoint` to the real path. The [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#linked-name-entrypoint) page has the detail.
