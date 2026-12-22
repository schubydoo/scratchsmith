---
default: deprecated
---

#### An unchecked `--oci-archive` path to a stream in GitHub Actions

3.0 checks an archive at a path such as `/dev/fd/3` after `3>&1` as it checks one at `/dev/stdout`, so a workflow command in it fails the pack. Name a file path for `--oci-archive`. The [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/) page has the detail.
