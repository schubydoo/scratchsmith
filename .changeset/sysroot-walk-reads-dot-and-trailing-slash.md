---
default: patch
---

#### Without openat2, the `--sysroot` walk reads `.` and a trailing `/` as the kernel does

Where openat2 is missing or blocked, scratchsmith walks a `--sysroot` path itself. Through
2.6.1, that walk dropped a `.` part and a trailing `/` in a link value, so a link such as
`lib -> libc.so.6/` opened the file. Now such a link fails, as it does with openat2.
