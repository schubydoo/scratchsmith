---
default: patch
---

#### The GitHub Action removes its temporary folder and keeps each output whole

The Action now removes the folder of its download at the end of that step, also if the step fails, so a self-hosted runner does not collect them. Its `rootfs` output now holds the whole path when the name of the `output` directory has a line break.
