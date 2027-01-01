---
default: patch
---

#### A Ctrl-C ends scratchsmith by the signal each time

A terminal sends a Ctrl-C to scratchsmith and also to `cosign sign`, `cosign attest`, `strip`, `upx`, `localedef` and the container engine's command. If such a tool ended first, scratchsmith could report it as failed and exit `1`, and did so often for the engine's `load` without `--smoke`. It now ends by SIGINT each time, as [documented](https://schubydoo.github.io/scratchsmith/latest/reference/#a-run-ended-by-a-signal). The same holds for a Ctrl-\ (SIGQUIT).
