# setxattr spray

> Use `setxattr()`/`lsetxattr()` with a controlled-size value buffer as a generic kmalloc heap-spray primitive: allocation size equals the value length and contents are fully attacker-controlled.

## Mechanism

The xattr write path does `kvalue = kmalloc(size, GFP_KERNEL | __GFP_NOWARN)`, then `copy_from_user(kvalue, value, size)`, then `kfree(kvalue)`. The allocation size is exactly the user-supplied value length and the bytes are exactly the user's buffer, with no header overhead.

!!! note
    By choosing the value length you steer the allocation into a specific cache (`kmalloc-8/16/32/.../n`); by choosing the bytes you control the whole object. This makes it a *generic* kmalloc spray usable to momentarily reclaim a freed slot or shape the freelist for the next allocation, across slab sizes and without the 16-byte header penalty that `sendmsg`/`msgsnd` sprays carry.

## Walkthrough

```c
char val[64];                         // value length selects kmalloc-64
memset(val, 0x41, sizeof(val));       // fully controlled contents
for (int i = 0; i < 512; i++)
    setxattr("/tmp/spray", "user.x", val, sizeof(val), 0);  // each: kmalloc(64)+copy+kfree
```

Expected result: 512 transient kmalloc-64 allocations of `0x41`-filled memory, each reclaiming a freed kmalloc-64 slot for the brief window before `setxattr()` frees it.

!!! warning
    Plain `setxattr` **frees the buffer before the syscall returns**, so the spray is *transient* — good for momentarily reclaiming a freed slot or seeding the freelist, but it does not persist. To hold the allocation alive (e.g. to overlay a freed UAF object indefinitely), stall the `copy_from_user()` with `userfaultfd` or a FUSE mapping. Alexander Popov's CVE-2021-26708 exploit uses exactly this `setxattr()`+`userfaultfd()` pairing to partially overwrite `msg_msg.security`.

## Mitigation

Hardened usercopy, `CONFIG_SLAB_FREELIST_RANDOM`/`HARDENED`, and per-call-site slab separation (`RANDOM_KMALLOC_CACHES`) reduce reliability; xattr value-size limits cap which caches are reachable.

## References

- [Linux Kernel universal heap spray (Vitaly Nikolenko, duasynt)](https://duasynt.com/blog/linux-kernel-heap-spray)
- [Four Bytes of Power: Exploiting CVE-2021-26708 (Alexander Popov)](https://a13xp0p0v.github.io/2021/02/09/CVE-2021-26708.html)
