---
default: minor
---

#### `diff` names FIFOs, sockets and devices

`diff` now lists each FIFO, socket or device that is in only one tree, or whose type or device number differs, in the text and in the new JSON field `special_files`. Up to 2.10.0, it skipped them and could print `no changes`. If nothing else differs, `--exit-code` still exits `0`, and a new warning says that 3.0 exits `1`.
