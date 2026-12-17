---
default: security
---

#### `pack` refuses a library or loader written in place while it runs

Through 2.6.2, a library, `--include`d file or the loader that was rewritten or truncated in place
after scratchsmith read it shipped from the held file. Now `pack` compares the copy's length and
modification time with that read, refuses a copy that differs, names the file and exits 1.
