---
default: security
---

#### A registry password goes only to a realm that scratchsmith checked

Up to 2.7.0, a registry that redirected `/v2/`, or changed its answer there, could get a stored username and password sent to a realm that scratchsmith had not checked, also over plain `http`. Now `--push`, `index` and `verify` follow the redirect and check the realm themselves, and an identity token works behind such a redirect too. As a security exception, they exit 1 if the redirect leads to a Bearer challenge through an `http` address, or to one whose realm is missing, not `https`, or answers with a redirect. `http` on a loopback address still works for a local registry. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#a-registry-password-sent-to-an-http-realm-or-across-a-redirect).
