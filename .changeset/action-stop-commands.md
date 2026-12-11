---
default: security
---

#### The GitHub Action turns off workflow commands while it packs

The action's pack step now turns off the runner's workflow commands while scratchsmith runs. Its
report, warnings and hook output carry names from the packed binary and its libraries, so a binary
could print `::add-mask::`, `::error::` or other commands into the job. They now do nothing. A
hook that masks a secret with `::add-mask::` no longer masks it, so mask secrets in a step before
the action.
