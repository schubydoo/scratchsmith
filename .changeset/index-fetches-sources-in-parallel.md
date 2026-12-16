---
default: perf
---

#### `index` fetches up to four sources at a time

Through 2.6.1, `index` fetched each source image one after the other. Now it fetches up to four
at the same time. The index entries, the pushed digest and the first error still follow the
order of the sources. With six sources on ttl.sh, the median `index` run went from about 3.8 s
to about 2.0 s.
