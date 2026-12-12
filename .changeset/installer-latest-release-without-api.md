---
default: patch
---

#### install.sh finds the latest release without the GitHub API

Without `VERSION`, `install.sh` asked the GitHub REST API for the latest release. That API
allows 60 anonymous calls an hour per address, so on a shared CI runner, a NAT or an office
network the install could fail with "could not ask GitHub for the latest release". It now
follows the github.com redirect from the release page to the latest tag, with curl or wget,
and makes no API call. `VERSION` still installs the tag you name, with or without its `v`.
