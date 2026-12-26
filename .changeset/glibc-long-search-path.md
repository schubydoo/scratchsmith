---
default: security
---

#### A glibc program with a very long search path is searched quickly and in little memory

`$ORIGIN` in the search path of a program or library can expand to a long text, and `pack` and `graph` made that text for every entry before the search. Through 2.7.5, a crafted program with a search path of 1 MB could take a minute and 3 GB of memory, and with `--sysroot` a short chain of crafted libraries took as long. Now they expand one entry at a time and look up each directory at most once for each search path, so the same files take a few seconds and less than 100 MB. This also holds for `pack --add-file` with `--sysroot`. `--verbose` now shows a repeated entry once, at most 64 directories, and only the start of a path of more than 4,096 bytes.

`pack` and `graph` also try a search path that holds a `:` whole, as one directory. With `--sysroot`, they now skip a path that expands to more than 4 MiB. If only such a path leads to a library, they exit `1`, as a security exception, where they exited `0` before. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#an-elf-whose-names-exceed-what-any-loader-opens).

ld.so expands an entry once, so a `$LIB`, `$PLATFORM` or `$ORIGIN` in the name of the object's own directory stays as it is. `pack` and `graph` now search that directory first. A library that only the old reading finds still ships, with a note.
