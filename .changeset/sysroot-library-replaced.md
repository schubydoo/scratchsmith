---
default: patch
---

#### Warn if one library replaces another in the image

With `--sysroot`, a library outside the root and one in it can have the same path in the image, which holds only one of them. If the two differ, `pack` now names the library that is not in the image and the one that replaced it. Before, it warned only about a program that loads the wrong library, and gave a reason that did not fit. That warning now gives the right one. What the image holds does not change.
