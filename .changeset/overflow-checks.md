---
default: minor
---

#### Stop on an integer overflow in place of a wrong result

If a calculation in scratchsmith overflowed an integer, the release binary went on with the wrong number. Now it stops with an error message that names the place in the code, and a shell usually reports exit code `134`. No input is known that causes this. If you see it, please report it as a bug.
