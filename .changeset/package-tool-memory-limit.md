---
default: patch
---

#### Name the memory limit of a package tool only if it was set

With `--sysroot`, `pack` limits the memory of `rpm`, `rpmdb` and `dpkg-query`. If one failed, the error always named that limit, also when the system had refused it or your own limit was lower. Now the error names the limit only if the tool had it.
