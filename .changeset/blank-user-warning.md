---
default: minor
---

#### `--user` warns on an empty uid, a uid of only whitespace, and every spelling of uid 0

`pack` with an empty uid, such as `--user ""` or `--user :1000`, or a uid of only whitespace,
such as `--user " "`, in `--user` or the `user` key, now prints a deprecation warning on standard
error. An empty uid, and uid `0` spelled another way, such as `00`, `+0` or `-0`, now also gets
the warning that the image runs as root, as `--user 0` already did, because the container runtime
runs it as uid 0. The pack and its exit
code are unchanged. Name a uid, such as `65532`, or leave `user` out for the non-root default.
