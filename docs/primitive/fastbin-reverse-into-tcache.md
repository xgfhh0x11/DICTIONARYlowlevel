# fastbin reverse into tcache

> Drain a poisoned fastbin into tcache in reverse to get a size-check-free arbitrary write.

## Mechanism

Fill several chunks into a fastbin, then use a heap overflow/UAF to overwrite the
`fd` of a **victim** fastbin chunk with a (safe-link-mangled) target address. When the
tcache for that size is empty and you `malloc` 7 times, glibc **drains the whole
fastbin into the tcache in reverse order** (the stashing loop in `_int_malloc`). The
poisoned chunk lands at the **front** of the tcache, so the very next allocation
returns the attacker-chosen address.

!!! note
    The decisive advantage over `fastbin-dup-into-stack`: the tcache stash path
    **skips the fastbin size checks**, so no forged size field is needed at the
    target — any writable address works.

## Walkthrough

```c
// fill tcache (7 frees), then push N chunks into the fastbin.
// overwrite one victim's fd with the safe-link-mangled target:
*(size_t**)victim = (size_t*)((long)&stack_var[0] ^ ((long)victim >> 12));

// emptying the fastbin into tcache happens in reverse:
for (int i = 0; i < 7; i++) malloc(0x40);   // drains fastbin -> tcache (reverse)
                                            // poisoned entry now at tcache head
void *p = malloc(0x40);                     // returns &stack_var[0]
assert(p == (void*)&stack_var[0]);
```

**Expected output:** the final allocation equals the target address and the assert
passes. Because the reverse-stash into tcache bypasses fastbin size validation, the
target needs no fake chunk header — purely an address.

## Mitigation

Safe-linking (2.32+) forces a heap leak to mangle the `fd`; the tcache `key`/count
fields add light consistency. The technique remains a reliable arbitrary-write
primitive on affected glibc once a leak is held.

## References

- [fastbin_reverse_into_tcache.c (glibc_2.35)](https://raw.githubusercontent.com/shellphish/how2heap/master/glibc_2.35/fastbin_reverse_into_tcache.c)
- [CTF-Wiki: fastbin attack](https://ctf-wiki.org/pwn/linux/user-mode/heap/ptmalloc2/fastbin-attack/)
