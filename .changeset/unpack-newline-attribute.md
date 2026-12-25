---
default: patch
---

#### `unpack` reads a layer with a newline in an attribute value

Through 2.7.4, `unpack` refused a layer whose PAX header holds a newline in a value, although Docker loads it. A binary `security.capability` value can hold that byte. Now `unpack` writes the same files as Docker. It still refuses the layer if the newline makes the two read another name, link target, size or sparse record.
