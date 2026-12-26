---
default: security
---

#### No file of the project can take the place of the scanned files

`pack` checks that the directory where grype starts has no entry that grype would read in place of the files of the image. Through 2.7.5, an entry added right after that check still counted, so a scan could report on other files. Now `pack` gives grype 0.104 or later the tree in a form that cannot name such an entry. An older grype works as before.
