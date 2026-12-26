---
default: patch
---

#### `unpack` warns about a whiteout that runtimes read in another way

In a rare image, a whiteout comes after an entry that some container runtimes then delete and others keep. `unpack` keeps the file, and through 2.7.6 it said nothing. Now it prints one warning that names the whiteout. We know of no tool that writes such an image.
