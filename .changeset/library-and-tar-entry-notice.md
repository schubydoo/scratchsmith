---
default: deprecated
---

#### A file that does not fit the program, and an unknown tar type

3.0 refuses [a library of another byte order or ARM float type](https://schubydoo.github.io/scratchsmith/latest/deprecations/#library-of-another-byte-order) than the program. It also refuses a program from `--add-binary` or a tini from `--init` of another byte order or, if it and the program are dynamic, of the other float type. With `--sysroot`, it also refuses [a needed name that ends in `/` after a file](https://schubydoo.github.io/scratchsmith/latest/deprecations/#needed-name-that-ends-in-a-slash). `unpack` refuses an image with [a layer entry of tar type `7` or of an unknown type](https://schubydoo.github.io/scratchsmith/latest/deprecations/#layer-entry-of-an-unknown-type). Each warning says what to change.
