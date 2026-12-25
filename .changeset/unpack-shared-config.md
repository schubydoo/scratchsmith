---
default: perf
---

#### `unpack --platform` is fast when many images share one config

If the index gives no platform, `unpack --platform` reads it from the config of each image. Through 2.7.4, it read and parsed a config again for each image that names it, so an archive with 200 images and one large config took many seconds. Now it does so once for a config that images share. The image that it picks and the checks of the archive do not change.
