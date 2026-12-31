---
default: minor
---

#### Warnings for a library or a layer entry that 3.0 refuses

`pack`, `graph` and `unpack` now name 3.0 for three more inputs that it refuses, with the same exit code as before. A library of another byte order or ARM float type gave no warning up to 2.9.5. The other two gave a warning that did not name 3.0. The entry under Deprecated names each one.
