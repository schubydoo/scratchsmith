---
default: minor
---

#### The reports of `verify` and `pack github` name the repository of the signer

The JSON report of `verify`, and `source.signer` in that of `pack`, have the new field `github_workflow_repository`. It holds the GitHub repository that Scratchsmith had cosign check, and that cosign confirmed, else null. The text reports name that repository too.
