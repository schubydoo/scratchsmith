---
default: security
---

#### A file added to the project during a pack no longer changes the scan

`pack` checks that the directory where grype starts has no entry that grype would read in place of the files of the image. Through 2.7.5, an entry added right after that check still counted, so a scan could report on other files. Now it does not. This needs grype 0.104 or later.
