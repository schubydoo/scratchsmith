---
default: security
---

#### Registry errors also hide the query of an address without `https://`

In 2.7.3, an error or warning of `--push`, `index` or `verify` left the query out of a full URL only. If a registry wrote a signed address without a scheme (`host/path?key=value`) or percent-encoded in its own text, the query stayed, for example in a CI log. Now scratchsmith leaves it out there too. A question mark with no `=` after it in the same word stays, so normal text reads as before.
