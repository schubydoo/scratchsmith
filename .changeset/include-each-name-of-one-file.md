---
default: patch
---

#### Each `--include` name of one library opens in the image

With `libx.so` and `libx.so.1` both linking to one file, `--include libx.so.1 --include libx.so` put only the first name in the image. So `dlopen("libx.so")` failed there. The image now has each name that the loader looks for. This also covers two names that the binary and its libraries record for one file.
