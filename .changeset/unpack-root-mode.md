---
default: minor
---

#### `unpack` warns if the mode of the image root can keep out a user who is not root

If the last layer entry for the image root, such as `./`, has a mode such as `0700` or `0750`, `unpack` now prints one warning. Some container runtimes, such as podman 5.8.9 and 6.2, use that mode for `/`, and a user who is not root can then get `Permission denied`. Docker 29 ignores it, and 2.11.0 said nothing. The exit code and the JSON report do not change.
