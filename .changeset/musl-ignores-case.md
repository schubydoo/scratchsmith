---
default: patch
---

#### Find each library of a musl program in a directory that ignores case

After 10,000 lookups in one search path, the walk for a musl program compared a needed name with the names in each directory byte for byte. Through 2.7.6, it could then miss a library in a directory that ignores case, such as a macOS folder mounted in a container, and take another copy with no message. Now it looks up each name in such a directory, and on every file system except ext2 to ext4, XFS, Btrfs and tmpfs. A program with a very long search path can take some seconds longer there, such as on the overlay of a container.
