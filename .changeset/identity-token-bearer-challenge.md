---
default: patch
---

#### A registry login finds the Bearer challenge among several

A registry can offer more than one way to log in, such as Basic and Bearer. When the registry named Basic first, a Docker identity token failed. A password login missed a Bearer challenge on the same header line as Basic. Then the password went out without the https check on the token address. Both logins now find the Bearer challenge in every header and check its address the same way.
