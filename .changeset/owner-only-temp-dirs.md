---
default: security
---

#### `pack` keeps its temporary files private to your user

Other local users often had read access to the temporary directories of `pack`. They are now readable only by you (mode 0700), whatever your default file permissions. The archive that `pack` hands to the container engine is readable only by you, too. `--tmp` now sets the image's `/tmp` mode without following a link swapped in at that path.
