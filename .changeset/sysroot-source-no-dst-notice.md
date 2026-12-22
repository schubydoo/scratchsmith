---
default: deprecated
---

#### The `--sysroot` prefix in the image path of an added file

With no `DST`, 3.0 puts `--add-file DIR/etc/app.conf` at `/etc/app.conf`. To get that now, write `SRC:DST`. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#sysroot-source-no-dst).
