---
default: minor
---

#### Warnings for what 3.0 refuses

Some inputs that `pack`, `graph` and `lint` accept will fail in 3.0. They now say so on standard error, with the same exit code as before. Through 2.7.7, some of them gave a warning that did not name 3.0, and others gave none. The entries under Deprecated name each one.
