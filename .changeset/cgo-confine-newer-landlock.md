---
default: minor
---

#### Stop more in a confined cgo build on a newer kernel

`pack go --cgo --cgo-confine` now uses the newer Landlock rules that the kernel has. From Linux 6.10 the build cannot send commands to devices other than `/dev/null`, from 6.12 it cannot send signals to your other processes or connect to their abstract Unix sockets, from 7.1 it cannot connect to other Unix sockets such as Docker's, and from 7.2 it cannot use UDP. A build that needs one of these, such as a compiler wrapper with a server on the host, now exits `1` where it exited `0`: set `CC` to the compiler itself. Before Linux 6.10 nothing changes.
