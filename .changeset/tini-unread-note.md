---
default: patch
---

#### `--init` no longer says that a tini is staged in place of itself

If the only tini could not be read at first, the warning said that it cannot be read, so that same file is staged. That warning is gone. The one that names the read error stays.
