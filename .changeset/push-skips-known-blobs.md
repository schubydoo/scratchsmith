---
default: perf
---

#### `--push` skips blobs that the registry already has

Through 2.6.1, `--push` uploaded the layer and the config on every push. The registry often
held them already. Now `--push` asks the registry first and uploads only a missing blob. A reproducible
image pushed again, or under a new tag, sends no layer bytes. In a test, a repeated push of an
`ffmpeg` image skipped a 97 MB layer upload.
