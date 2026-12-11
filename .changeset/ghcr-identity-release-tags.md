---
default: security
---

#### The GHCR image check accepts only the image's own release tag

The `cosign verify` command in the verifying docs now accepts the release workflow's signature
only at the `v<ver>` tag of the image being checked, not at any tag. A pre-release such as
`v2.6.0-rc.1` is checked at its own tag in the same way. For a floating tag such as `:latest`,
the docs give a pattern that accepts only `vX.Y.Z` tags, and they show how to tie the signature
to the tag's commit with `--certificate-github-workflow-sha`. The release workflow now runs only
from a `vX.Y.Z` tag or a `v` pre-release tag, and refuses any other tag. A pre-release image gets
only its own version tag and never moves `:latest`. Update a saved copy of the old command.
