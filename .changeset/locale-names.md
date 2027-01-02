---
default: patch
---

#### The locale warnings follow the rules of glibc

With `--locale`, the pack no longer warns about a `LANG` or `LC_*` entry that glibc does not read, such as `LANG` if `LC_ALL` is set, or that leads glibc to the staged locale, such as `LANG=de_DE.UTF-8@euro` with `de_DE.UTF-8`. It now warns if glibc does not read the staged locale for the selected name, as `C.UTF-8` for `LANG=C.utf8`, and names the one to select. The warning for `C.UTF-8` without `--locale` now names the locale that `--locale` finds on this machine, so its advice also works on Debian 13 without the `locales` package.
