---
default: patch
---

#### Link an `--add-binary` library to where another library looks for it

If a library that the added one loads needs it back, the loader can look for it at another path than the one you gave, for example when that path goes through a linked directory. Through 2.7.5, the image had no file there, so the added library failed to load, with no warning. Now `pack` makes a link there. If another file is at that path, `pack` warns that the loader can load both.
