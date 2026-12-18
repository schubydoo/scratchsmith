---
default: patch
---

#### The action's `push` input packs with the docker runtime

Through 2.6.2, with `--runtime podman` or `--runtime nerdctl` in `args` or a `--config` file,
the `push` input ran `docker tag` on the fixed tag `scratchsmith/<name>:packed`. So it failed,
or it pushed an older image that docker kept under that tag. Now, when `push` is set, the
action packs with `--runtime docker`, and another runtime in `args` fails the step before the
pack. On a runner where `docker` is the podman-docker shim, drop `--runtime` from `args`.
