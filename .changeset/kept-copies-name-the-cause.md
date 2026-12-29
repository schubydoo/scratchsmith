---
default: patch
---

#### Name the missing library when `pack` keeps a copy that the loader skips

If a program misses a library with the copies that the loader takes, `pack` and `graph` keep the copies of an older release and warn. The warning now names the missing library, or the file that Scratchsmith refuses and why. It lists at most 16 copies and says how many more there are.
