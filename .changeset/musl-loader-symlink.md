---
default: patch
---

#### A musl program that opens the loader through a symlink starts in the image

If a program or a dynamic tini needs a library that is a symlink to musl's loader, by a path such as `/opt/b/libcopy.so` or in the real folder of the loader, `pack` could leave the symlink out with no warning. Then the program or `/tini` did not start in the image. The image now has the link. A file of your own at that path stays. If the image has the loader at another path than its real one and a file with the name of the link somewhere else, `pack` leaves the link out and warns.
