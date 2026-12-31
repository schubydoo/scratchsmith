---
default: deprecated
---

#### A relative path in `--workdir` or the `workdir` key

3.0 will refuse a relative working directory, such as `--workdir data`. Write an absolute path, such as `/data`. An empty value stays accepted. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#relative-workdir).
