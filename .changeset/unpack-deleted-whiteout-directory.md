---
default: patch
---

#### `unpack` warns about a whiteout in a directory that the layer deletes

If a whiteout lies in a directory that an earlier whiteout of the same layer deletes, some container runtimes show that directory, empty, and others do not. `unpack` still leaves it out, as overlay storage does, and now prints its warning that runtimes can show other files. We know of no tool that writes such a layer.
