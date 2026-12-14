---
default: patch
---

#### `unpack` errors quote and bound the archive's entry names

Six `unpack` refusals showed an entry name from the archive in full and without quotes. A hostile GNU long name of 1 MiB made one error line about 6 MiB long. A name was also able to fake scratchsmith's own words. Now these errors show the name in double quotes, cut at 8 KiB with a count of the bytes left out. The exit code does not change.
