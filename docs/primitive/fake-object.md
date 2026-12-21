# Fake object

> Forging a counterfeit allocator/kernel structure in controlled memory so it is dereferenced.

## Mechanism

The attacker crafts a counterfeit allocator or kernel structure inside memory they
already control (a stack buffer, a global, or an attacker-written heap region),
forging the metadata fields the consumer inspects, then tricks it into operating on
the fake. The consumer's integrity checks read exactly those forged fields, so if
they are set plausibly the fake is accepted.

!!! note
    In glibc `house-of-spirit`, a fake `malloc_chunk` is built so `free()` accepts it
    and links the attacker's pointer into a fastbin/tcache; a later `malloc` returns
    it, yielding an arbitrary write. The same idea drives kernel exploitation, where
    a forged `file`/`cred`/ops struct in controlled memory makes the kernel
    dereference an attacker function pointer or length field.

## Walkthrough

`house_of_spirit` forges a chunk on the stack and frees it into a fastbin:

```c
long fake_chunks[10] __attribute__((aligned(0x10)));
fake_chunks[1] = 0x40;     // forged size field: a valid fastbin size
fake_chunks[9] = 0x1234;   // next chunk's size: must pass 2*SIZE_SZ < size < av->system_mem

void *victim = &fake_chunks[2];  // "user data" pointer of the fake chunk
free(victim);                    // free() believes this is a real chunk -> fastbin
void *p = calloc(1, 0x30);       // malloc returns the fake pointer -> write primitive
```

The two forged size fields are exactly what the allocator's integrity checks read:
`0x40` for the chunk itself (must be a valid fastbin size, 16-byte aligned) and a
plausible "next size" `0x1234` (must satisfy `2*SIZE_SZ < size < av->system_mem`).
Once `p == victim`, writes through `p` land at the attacker-chosen address.

??? example "Expected result"
    ```
    p == &fake_chunks[2]  -> malloc handed back the forged chunk
    ```

## Mitigation

Allocator integrity checks (size/alignment/`system_mem` bounds, safe-linking on
`fd`), kernel `CONFIG_HARDENED_USERCOPY`, struct layout randomization, and pointer
authentication raise the cost of forging a structure that passes validation.

## References

- [house_of_spirit.c (glibc_2.31)](https://github.com/shellphish/how2heap/blob/master/glibc_2.31/house_of_spirit.c)
- [shellphish/how2heap](https://github.com/shellphish/how2heap)
