---
default: security
---

#### A JSON report shows no raw control character

`--format json` and the report file of a `post-pack` hook printed DEL, the C1 controls and the Unicode characters that reorder a line as they were. Now each is a `\u` escape. A JSON parser reads the same values as before.
