---
default: deprecated
---

#### A limit of grype's own when grype could not read a file of the image

3.0 fails such a pack, as `--scan-fail-on` does already. That is a limit such as one in `GRYPE_FAIL_ON_SEVERITY`, in a file named in `GRYPE_CONFIG`, or in `~/.grype.yaml`, if grype reports it. Fix the cause that the warning names, such as a `TMPDIR` with too little room. A damaged archive or a failed update of grype's database still only warns. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#own-limit-missed-file).
