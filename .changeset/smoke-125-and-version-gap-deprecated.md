---
default: deprecated
---

#### A `--smoke` run that exits 125, or follows a library-version warning

Two smoke runs that 2.5.0 passed now pass with a deprecation warning on standard error, and
3.0 will fail the pack for them. One exits with code 125, which docker, podman and nerdctl use
when they cannot run the image, though a program may also exit 125 itself. The warning quotes the
engine's messages. The other follows a pack that warned that the binary, an `--add-binary` file
or a staged library needs a library version the image lacks: the program started, but that
object will not. The exit code is unchanged. See
[Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#deprecated-input-shapes).
