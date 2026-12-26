---
default: patch
---

#### No deprecation for an `--output` directory that a private parent directory protects

When `pack --no-build` stages in the output directory itself, it prints a deprecation if another user can change that directory. It did so for each directory that its group can write to, which is the default with umask `002` on Fedora and RHEL. Now such a directory does not count if a directory above it is yours and closed to all others, such as a home directory of mode `700`. [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#output-staged-in-place) has the details.
