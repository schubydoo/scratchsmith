---
default: minor
---

#### `pack` says that 3.0 changes the default entrypoint for a link to another name

`pack /usr/bin/id`, where `/usr/bin/id` is a link to `/bin/busybox`, makes an image that runs `/bin/busybox`, and `pack` has warned about that since 2.6.2. The warning now also says that in 3.0 the default entrypoint becomes the path you name. A new line on standard error says the same and names the way to keep the real path. The image and the exit code do not change.
