---
default: perf
---

#### Search long musl search paths faster

For a musl program, the time to find its libraries grew with the number of search path entries times the number of needed libraries. With 20,000 entries and 1,000 libraries, `graph` took about 30 seconds or more. Now it takes less than a second.
