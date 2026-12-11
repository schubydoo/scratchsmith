---
default: security
---

#### `unpack` reads PAX records, name prefixes and modes the way container runtimes do

`unpack` now refuses, and exits `1` before writing any file from that layer, a layer entry whose PAX header repeats `path`, `linkpath` or `size`, gives one of them empty, or gives a `size` that is not a number or differs from the tar header, and an entry with an empty GNU long name or link. It also refuses a name prefix or mode that Go's tar reader reads another way: a name prefix that Go reads at another length (the short prefix of a star header), the prefix of an old GNU header whose times do not parse, and a mode with a leading NUL or in base-256 form, which could make a file setuid in the container while `unpack` reported nothing. Docker and containerd read each of these differently, so the unpacked tree could hide files that run. No image built by Docker or BuildKit holds one, so no working image depends on the old reading. A malformed directory mode no longer prints raw archive bytes in the error. See [Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#refused-without-a-deprecation-cycle).
