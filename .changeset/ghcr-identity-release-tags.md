---
default: security
---

#### The GHCR image check accepts only a `vX.Y.Z` release tag

The `cosign verify` command in the verifying docs now accepts the release workflow's signature
only at the `v<ver>` tag of the image being checked, not at any tag. For a floating tag such as
`:latest`, the docs give a pattern that accepts only `vX.Y.Z` tags, and they show how to tie the
signature to the tag's commit with `--certificate-github-workflow-sha`. The release workflow now refuses to run from
any other tag. Update a saved copy of the old command.
