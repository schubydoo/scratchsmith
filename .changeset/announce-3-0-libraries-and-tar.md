---
default: minor
---

#### Warnings for more files and layer entries that 3.0 refuses

`pack`, `graph` and `unpack` now name 3.0 for more inputs that it refuses, with the same exit code as before. Up to 2.9.5, a library, an `--add-binary` file or a tini of `--init` that does not fit the byte order or ARM float type of the program gave no warning, or only one that says that Scratchsmith keeps the copy. A needed name that ends in `/` and a layer entry of an unknown tar type gave a warning that did not name 3.0.
