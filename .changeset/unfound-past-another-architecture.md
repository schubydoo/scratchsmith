---
default: patch
---

#### `pack` warns past a library of another architecture

glibc's loader skips a library of another architecture on the search path and looks further. The check for libraries that the image's loader does not find, or takes from another place, stopped at such a file, for example one from `--add-file`, so its warning was missing. It now goes on as the loader does, and the `--add-file` that it advises names a free place, if there is one. The exit code stays the same.
