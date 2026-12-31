---
default: deprecated
---

#### A limit of grype's own when grype could not read a file of the image

3.0 fails such a pack, as `--scan-fail-on` does already, also if an entry that grype can read as its configuration came into the directory of the pack during the scan. It counts a limit such as one in `GRYPE_FAIL_ON_SEVERITY`, in a file named in `GRYPE_CONFIG`, or in `~/.grype.yaml`, if grype reports it. Fix the cause that the warning names, such as a `TMPDIR` with too little room. A damaged archive still only warns, and so does a failed update of grype's database if grype can go on without it. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#own-limit-missed-file).
