---
default: patch
---

#### A musl program that needs a copy of musl's libc under another name starts in the image

musl's loader opens such a copy, for example `libcopy.so`, and then uses itself in its place. `pack` left the copy out with no warning, so the program did not start in the image. The image now has a link to the loader at the path of the copy. A file of your own at that path stays. If a file with the name of the copy is somewhere else in the image, `pack` leaves the link out and warns.
