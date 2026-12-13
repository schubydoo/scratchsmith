---
default: patch
---

#### The action finds the latest release without the GitHub API

The action installs the latest scratchsmith when it runs from a ref that is not a `vX.Y.Z` tag,
such as a SHA pin or a branch, or with `version: latest`. It now finds
that release through the github.com redirect, not the REST API with the job's `GITHUB_TOKEN`.
A busy repository that had used up that token's hourly API limit failed the install with HTTP
403. The action no longer sends the token anywhere.
