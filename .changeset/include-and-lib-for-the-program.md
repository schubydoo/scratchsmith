---
default: patch
---

#### Take an `--include` library and `$LIB` that fit the program

For an `--include` name in a search path directory with `:` in its name, `pack` and `graph` took a copy for any CPU. They now go on to a copy that fits, as they do for the other libraries. The value of `$LIB` now also comes from a libc with the byte order and ARM float type of the program. If a library is then missing or refused, the picks of 2.9.3 stay, with a warning. The image can hold another copy, so `--scan-fail-on`, `--max-size`, `--deny` or `--require` can give another result, and a copy whose soname has a `..` part fails the pack.
