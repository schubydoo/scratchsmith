---
default: minor
---

#### `unpack` reports the mode and owner of each setuid or setgid file

`unpack` clears the setuid and setgid bits, so `diff` on two unpacked images cannot show a file that became setuid. The new `privileged_paths` field of `unpack --format json` gives the path, mode, user ID and group ID of each such file in the image, and the warning on standard error shows them too. Compare the field of two unpacks to catch a file that changes from setgid to setuid, or a setuid file that now belongs to root. The [usage guide](https://schubydoo.github.io/scratchsmith/latest/usage/#diff-two-builds) has the command.
