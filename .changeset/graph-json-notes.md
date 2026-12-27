---
default: minor
---

#### Read the notes of `graph` in its JSON report

`graph --format json` has a new list, `notes`, with the notes about the library search, such as one for a search path entry that the loader does not search. Through 2.7.7, they were only on standard error, where `graph` still prints them. The list is empty when there are none, and `warnings` does not change.
