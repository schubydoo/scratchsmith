---
default: security
---

#### Check the GHCR image's signature at its own release tag

The `cosign verify` command in the verifying docs used to accept the release workflow's
signature at any tag of the repository. It now names the exact tag of the version you check,
`v<ver>`, which works for a pre-release such as `v2.6.0-rc.1` too. For a floating tag such as
`:latest` or `:X.Y`, the docs give a pattern that accepts only `vX.Y.Z` release tags, and show
how to also tie the signature to the tag's commit with `--certificate-github-workflow-sha`.
Update any saved copy of the old command. The floating `:toolbox` tag now moves only for a
`vX.Y.Z` release, never for a pre-release, as `:latest` already did. Images are signed only from
a `vX.Y.Z` tag or a pre-release tag such as `v2.6.0-rc.1`.
