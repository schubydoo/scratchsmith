---
default: patch
---

#### `pack` names a bad binary by the path you typed

In 2.6.5, an error about the binary or an `--add-binary` file that cannot be read or parsed showed its real path, such as `parsing /home/me/app/notes.txt as ELF`. It shows the path you typed again, such as `parsing ./notes.txt as ELF`. With a `--sysroot` other than `/`, it still shows the real path.
