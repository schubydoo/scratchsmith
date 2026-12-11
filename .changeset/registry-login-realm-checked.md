---
default: security
---

#### A registry password goes only to an https token realm

At a registry that asks for a token, such as Docker Hub or GHCR, a username and password from
the Docker config is now traded for a token by scratchsmith itself, under the same rules as an
identity token. The realm must be `https`, or `http` on a loopback address for a local registry,
and a redirect from it is refused. Before, the password went to whatever realm the registry
named, plain `http` included, and followed a redirect.
