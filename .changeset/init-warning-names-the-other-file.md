---
default: patch
---

#### The `--init` warning names the path of the other file

With a dynamic tini, `pack` warns if the image has another file with the name of one of tini's libraries. The warning now also gives the path of that file. If the image already has all that tini loads, it no longer says that `pack` did not add the files.
