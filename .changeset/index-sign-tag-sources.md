---
default: minor
---

#### `index --sign` warns when a source is a tag

`index` lists the digest the registry serves for each source. For a tag, that is whatever image the tag names at that moment, so `index --sign` could sign an index naming an image that someone with push access swapped in after your push. With `--sign`, each source named by a tag now prints one warning line to standard error, naming the digest it resolved to. Give the sources by digest, such as the `signed` reference that `pack --push --sign --format json` reports. The command and its exit code are unchanged.
