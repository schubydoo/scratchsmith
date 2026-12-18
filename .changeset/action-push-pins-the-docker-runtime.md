---
default: patch
---

#### The action's `push` input packs with the docker runtime

Through 2.6.2, the `push` input ran `docker tag` on the fixed tag `scratchsmith/<name>:packed`
when the runtime was podman or nerdctl, set by `--runtime` in `args` or by `runtime` in a
`--config` file. So it failed, or it pushed an older image that docker kept under that tag. Now,
when `push` is set, the action packs with `--runtime docker`, and `--runtime podman` or
`--runtime nerdctl` in `args` fails the step before the pack. On a runner where `docker` is the
podman-docker shim, drop `--runtime` from `args`.
