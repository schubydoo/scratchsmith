---
default: patch
---

#### In GitHub Actions, the line that names a hook comes before the hook's output

Scratchsmith prints `running the pre-pack hook [...]` before it runs a hook. In GitHub Actions, that line goes through one output filter and the hook's output through another, so the hook's first output could come first. Scratchsmith now waits until the line is out before it starts the hook.
