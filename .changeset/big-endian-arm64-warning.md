---
default: minor
---

#### `pack` warns about an aarch64 program that an arm64 host cannot run

The image of a big-endian or 32-bit (ILP32) aarch64 program is marked `arm64`, but a normal arm64 host cannot run it. `pack` now says so in a warning. It also warns about a big-endian x86_64 program, whose image is marked `amd64`. The mark and the exit code do not change.
