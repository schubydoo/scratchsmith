---
default: minor
---

#### An empty or whitespace-only uid in `--user` warns

`pack` with an empty uid, such as `--user ""` or `--user :1000`, or a uid of only whitespace,
such as `--user " "`, in `--user` or the `user` key, now prints one warning line to standard
error. The pack and its exit code are unchanged. Name a uid, such as `65532`, or leave `user`
out for the non-root default.
