---
default: minor
---

#### `pack` says that 3.0 changes the default entrypoint for a link to another name

On Alpine, `/usr/bin/id` is a link to `/bin/busybox`, so `pack /usr/bin/id` makes an image that runs `/bin/busybox`. `pack` has warned about that since 2.6.2. The warning now also says that in 3.0 the default entrypoint becomes the path you name. A deprecation line on standard error says the same. The image and the exit code do not change.
