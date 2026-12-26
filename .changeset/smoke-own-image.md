---
default: patch
---

#### Test the image of this pack with `--smoke`

Two packs at the same time of programs with the same file name could test each other's image with `--smoke`. The smoke run now uses a second, random image name, and removes it afterwards. It also passes `--pull=never`, so an engine that knows this option asks no registry about the image.
