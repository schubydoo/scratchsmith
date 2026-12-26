---
default: security
---

#### A file added to the project during a pack no longer changes a normal scan

`pack` checks that the directory where grype starts has no entry that grype would read in place of the files of the image. Through 2.7.5, an entry added right after that check still counted, so a scan could report on other files. Now `pack` names the files to grype 0.104 or later in a form that such an entry does not change. Only after a failed run does it try the older form.
