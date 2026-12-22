---
default: deprecated
---

#### The `--sysroot` prefix in the image path of an added file

With no `DST`, 3.0 puts `--add-file DIR/etc/app.conf` or `--add-binary DIR/opt/tool` at the path without `DIR`. To get that now, write `SRC:DST`.
