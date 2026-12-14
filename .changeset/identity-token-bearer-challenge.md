---
default: patch
---

#### An identity token login works when the registry names Basic first

A registry can offer more than one way to log in, such as Basic and Bearer. When the registry named Basic first, a login stored as a Docker identity token failed. Now scratchsmith finds the Bearer challenge in every header and runs the token exchange.
