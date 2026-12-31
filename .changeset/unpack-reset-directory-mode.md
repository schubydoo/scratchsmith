---
default: patch
---

#### `unpack` warns about a directory mode that some container runtimes reset

A later layer can hold a file or a whiteout in a directory of a lower layer and have no entry for that directory. Podman and Docker with the classic image store then show the directory with the mode `0755` on overlay storage, whatever mode the lower layer gives it. `unpack` keeps the mode of the lower layer, as before, and now prints one warning line. The exit code stays as it was.
