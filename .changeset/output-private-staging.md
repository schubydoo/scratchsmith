---
default: patch
---

#### `pack --output` stages in a private folder

Up to 2.6.5, `pack --no-build --output DIR` wrote each file straight into `DIR`. Another user who could write to `DIR` could swap an entry while the pack ran, and so change the rootfs or make the pack write outside `DIR`. Now the pack stages in a private folder inside `DIR`, moves the finished rootfs out of it at the end, and fails if an entry of the same name appeared in `DIR` in the meantime. In a CycloneDX SBOM of the rootfs, the `bom-ref` of the root component now differs on each run.
