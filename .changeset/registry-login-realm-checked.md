---
default: security
---

#### Refused: sending a registry password over plain `http`

Registries such as Docker Hub and GHCR trade your password for a token at an address they name. `--push`, `index` and `verify` now send it only to an `https` address, and never across a redirect. A registry on this machine (`localhost`) can still use `http`. Otherwise the command fails with exit `1` and names the address. If your own registry fails this way, set its token service to an `https` address.
