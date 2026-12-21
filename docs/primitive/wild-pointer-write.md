# Wild pointer write

> A write through a pointer whose value is uninitialized, stale, or attacker-influenced, landing at an essentially arbitrary address and corrupting whatever lives there.

## Mechanism

A "wild" pointer holds a value the program never intended to be a valid object
address — because it was used uninitialized (`access-of-uninitialized-pointer`),
left dangling after a free, or computed from corrupted/attacker-controlled
metadata. Writing through it stores data at that bogus address. When the pointer
value is influenceable, the store becomes a directed memory corruption:

> "If an attacker can influence a pointer's value, they may direct write
> operations to arbitrary memory locations. This allows modification of critical
> data structures, including function return addresses or control flow
> information." — CWE-787

!!! note
    Wild-pointer-write is the *generic shape* behind many specific primitives:
    once you can choose (or partially choose) the destination, it upgrades to an
    `arbitrary-write-primitive` (write-what-where). The distinction from a buffer
    overflow is that the bad address comes from the **pointer value itself**, not
    from walking off the end of a known buffer. CWE-465 (Pointer Issues) is the
    umbrella category; the concrete consequence is the CWE-787 out-of-bounds /
    out-of-object write.

## Walkthrough

Uninitialized-pointer write (the value is stack garbage):

```c
void f(int set, char *src) {
    char *dst;                 /* uninitialized -- holds stale stack bytes */
    if (set) dst = real_buf;
    /* attacker arranges !set */
    memcpy(dst, src, 32);      /* writes 32 bytes to a wild address */
}
```

Attacker-controlled pointer → write-what-where:

```c
struct node { long *where; long what; };
/* corrupt node->where via an earlier overflow/UAF, then: */
*n->where = n->what;           /* stores chosen value at chosen address */
```

A single controlled wild write is typically aimed at a high-value target —
a saved return address, a GOT/PLT entry (`got-plt-overwrite`), a function pointer,
or allocator metadata — converting one write into control-flow hijack.

??? example "ASan report for a wild/out-of-bounds store"
    ```
    ==5151==ERROR: AddressSanitizer: SEGV on unknown address 0x000041414141
        WRITE of size 8 at 0x000041414141 thread T0
        #0 0x... in f wild.c:7
    AddressSanitizer can not provide additional info (the address is wild).
    ```

## Detection

ASan/KASAN catch most out-of-object writes; the "wild" case often manifests as a
SEGV on a non-canonical/garbage address. MSan flags writes through uninitialized
pointers; static analysis (`-Wuninitialized`, clang-analyzer, Coverity) catches
the obvious uninitialized-`dst` form. CFI/RELRO turn a successful write into a
detected violation when it targets control data.

## Mitigation

Initialize every pointer (ideally to `NULL`) and null after free; validate
destination pointers/offsets against the intended object before writing;
full RELRO makes the GOT read-only; CET shadow stacks protect saved return
addresses; memory-safe languages or bounds-checked containers remove the class.

## References

- [CWE-787: Out-of-bounds Write](https://cwe.mitre.org/data/definitions/787.html)
- [CWE-465: Pointer Issues](https://cwe.mitre.org/data/definitions/465.html)
