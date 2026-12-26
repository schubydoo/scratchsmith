---
default: patch
---

#### Name `TUF_MIRROR` or `TUF_ROOT` when the install cannot check the signature

cosign gets Sigstore's trust roots through these variables. If one of them does not work or serves another Sigstore, `install.sh` and the GitHub Action refuse a good release. Through 2.7.6, `install.sh` then said only that the binary is possibly tampered with. Now both name the variable that is set. The check is as strict as before.
