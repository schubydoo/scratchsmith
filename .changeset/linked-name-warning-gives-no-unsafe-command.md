---
default: security
---

#### The linked-name warning gives no command for a name that cannot be pasted safely

Through 2.6.3, a pasted fix from the linked-name warning could run part of a crafted name. Now only a path of ASCII letters, digits, space and / . _ + - gets a command, and any other path gets the fix in words.
