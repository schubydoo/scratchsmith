---
default: patch
---

#### Skip a search path entry that leads through a file under `--sysroot`

An RPATH or RUNPATH entry such as `/lib/libfoo.so.1/..` goes on with `..` from a file, and `ld.so` cannot open it. Through 2.7.6, `pack --sysroot` and `graph --sysroot` read it as the folder of the file, so the image could get another library than `ld.so` takes. Now they skip such an entry of a glibc program. If the program's libraries cannot all be found without the entry, they still search it, with a warning. Checks such as `--deny`, `--require`, `--max-size` and `--scan-fail-on` now judge the copy that `ld.so` takes, so a pack that exited `0` can now exit `1`. `pack` also exits `1` if that copy has a soname with a `..` part.
