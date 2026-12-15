---
default: perf
---

#### `--push` skips blobs that the registry already has

Through 2.6.1, `--push` uploaded the layer and the config on every push. Now it asks the
registry first and uploads only a blob that the registry does not report. When the login can
also pull, a reproducible image pushed again to the same repository sends no layer bytes. In a
test, a repeated push of an `ffmpeg` image skipped a 97 MB layer upload.
