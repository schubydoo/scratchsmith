---
default: deprecated
---

#### An empty or whitespace-only uid in `--user` or the `user` key

An empty uid, such as `--user ""` or `--user :1000`, is deprecated, with a warning on standard error, and 3.0 will refuse it. The runtime runs such an image as uid 0. A uid of only whitespace, such as `--user " "`, is deprecated the same way: Docker does not start such an image. Name a uid, such as `65532`, or leave `user` out for the non-root default. See [Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/).
