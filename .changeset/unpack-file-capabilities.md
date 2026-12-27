---
default: minor
---

#### See the file capabilities of an image that you `unpack`

`unpack` now prints a warning for each file in the final image that carries file capabilities, which can give a program root's rights without a setuid bit. The new `file_capabilities` list in its JSON report names each file with its capabilities, such as `cap_net_raw`, and `file_capabilities_complete` is `false` if that list can be wrong or incomplete. 2.7.7 said nothing about them. The exit code does not change.
