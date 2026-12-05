---
title: notebook opened
categories: log
tags: [meta]
---

new notebook, first page. this is where i'll keep my ctf writeups, research
notes and anything that comes out of cve hunting.

## how this works

every entry is a markdown file. a ctf writeup starts like this:

```yaml
---
title: "baby-heap: tcache poisoning for fun"
categories: ctf
tags: [pwn, heap]
ctf:
  event: SomeCTF 2027
  challenge: baby-heap
  category: pwn
  points: 300
---
```

then it's just notes, code and screenshots. exploit code gets taped in like this:

```python
from pwn import *

io = remote("chall.example.com", 1337)
io.sendlineafter(b"> ", b"A" * 40 + p64(0xdeadbeef))
io.interactive()
```

## rules i stick to

> only authorized targets. ctf writeups go up after the event ends.
> real bugs go to the vendor first and get written up after a fix ships.

that's it. on to the first real entry.
