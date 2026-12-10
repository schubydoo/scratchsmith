---
default: security
---

#### Temporary directories are owner-only, and `--tmp` sets its mode without following a link

`pack` staged the image, wrote the archive for the container engine, and built a `pack go` program and an rpm database in temporary directories that took their mode from the umask. Under the usual 022 umask they were 0755, so any local user could read the staged program, libraries and `--add-file` content while the pack ran, and under a 000 umask could replace them before they were packed. These directories are now 0700 whatever the umask, and the engine archive is 0600.

`--tmp` checked the staged `/tmp` and then set mode 1777 by its path, so a link swapped in between could give 1777 to a directory outside the rootfs. It now sets the mode on the directory it opened, without following a link. A link or file at `/tmp` is still refused, as before.
