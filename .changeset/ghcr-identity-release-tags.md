---
default: security
---

#### The GHCR image check now names the exact release tag

The `cosign verify` command in the docs used to accept a signature made at any tag. It now names the tag of the version you check, such as `v2.6.0`. If you saved the old command, copy the new one from [Verifying releases](https://schubydoo.github.io/scratchsmith/verifying/). The `:toolbox` tag now moves only for a full release, never for a pre-release.
