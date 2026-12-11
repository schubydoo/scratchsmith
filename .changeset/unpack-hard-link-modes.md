---
default: security
---

#### `unpack` applies a hard link's mode as Docker does, and reports setuid by every name

A hard link entry now sets the mode of the file that it shares with its target, as Docker does,
with the setuid and setgid bits cleared as for any entry. `stripped_setid` and the warnings now
list every name of a file that the image makes setuid or setgid: a setuid link to a plain file
is listed under both names, and a plain link to a setuid file under neither. Before, the link
kept its target's mode, and the report followed only the entry that carried the bit. The
"Diff two builds" docs now say that `diff` does not see setuid drift between unpacked trees,
and show how to compare their `stripped_setid` lists.
The names of hard-linked files that `unpack` records count toward its 64 MiB limit on
recorded paths.
