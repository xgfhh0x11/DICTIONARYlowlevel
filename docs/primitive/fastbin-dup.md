# fastbin dup

> Double-free a fastbin chunk so the same pointer is handed out twice.

## Mechanism

The fastbin free path has only a **shallow** double-free guard: it rejects a free
*only if the chunk equals the current head* of the fastbin list
(`"double free or corruption (fasttop)"`). By freeing a different chunk in between,
the target is no longer the head, so a second free of it is accepted. The fastbin
then contains the same chunk twice, and two later allocations return the same pointer.

!!! note
    On glibc >= 2.26 you must first **fill the 7-entry tcache** for the size class so
    that frees fall through to the fastbin (the tcache double-free key check is
    separate). The how2heap 2.35 PoC warms up with `malloc(8)` x8 then `free` x7.

## Walkthrough

```c
int *a = calloc(1, 8);
int *b = calloc(1, 8);

free(a);
// free(a) again here would crash: a is the head of the fastbin
free(b);          // a is no longer the head
free(a);          // ACCEPTED -> list is now [ a, b, a ]

a = calloc(1, 8); // returns a
b = calloc(1, 8); // returns b
int *c = calloc(1, 8); // returns a AGAIN
assert(a == c);
```

**Expected output:** the 1st and 3rd `calloc` print the same address; `assert(a == c)`
passes ("If we malloc 3 times, we'll get [a] twice!"). The aliasing of `a` and `c`
gives overlapping allocations; overwriting the freed chunk's `fd` extends this into
an arbitrary-allocation primitive (see `fastbin-dup-into-stack`).

## Mitigation

The `fasttop` head check (partial); glibc tcache `key` field (2.29+) blocks the
tcache equivalent; safe-linking (2.32+) mangles `fd` so a leak is needed to aim it.
None fully stop fastbin dup once tcache is filled.

## References

- [fastbin_dup.c (glibc_2.35)](https://raw.githubusercontent.com/shellphish/how2heap/master/glibc_2.35/fastbin_dup.c)
- [CTF-Wiki: fastbin attack](https://ctf-wiki.org/pwn/linux/user-mode/heap/ptmalloc2/fastbin-attack/)
