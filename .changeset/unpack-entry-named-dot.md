---
default: patch
---

#### `unpack` warns of an entry for the image root that is not a directory

If a layer has an entry such as `.` or `/.` that is a file, link, device or FIFO, `unpack` now prints one warning. Some container runtimes, such as podman 5.8.7 and 6.2, refuse that layer, and 2.10.0 said nothing. `unpack` still leaves the entry out, and the exit code and the JSON fields do not change.
