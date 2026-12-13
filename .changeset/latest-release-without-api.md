---
default: patch
---

#### `install.sh` and the GitHub Action find the latest release without the GitHub API

Both used to ask the GitHub REST API for the latest release. On a busy runner or a shared network, that API's hourly limit sometimes failed the install. They now follow the github.com redirect to the latest tag, and the action no longer sends its `GITHUB_TOKEN` anywhere. You need to change nothing.
