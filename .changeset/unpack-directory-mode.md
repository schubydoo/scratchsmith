---
default: security
---

#### `unpack` sets the mode of a directory without following a link

Through 2.7.4, `unpack` set the mode of each directory by its path. Another local user who could write in the directory above could make it change the mode of a file or directory outside the output directory. Now it sets the mode on the directory that it opened, and never through a link. The unpacked tree is the same.
