# Info Leak / Pointer Leak ASLR Bypass

> Leaking a single in-bounds pointer reveals the base of a module, library, or kernel image, defeating ASLR/KASLR because every other offset inside that object is fixed.

## Mechanism

ASLR randomizes the *base* at which a module, shared library, stack, heap, or kernel image is mapped, but it does not randomize the *internal* layout of those objects. The relative offsets of functions, globals, vtables, and gadgets within a loaded image are fixed at link time.

!!! note "Invariant the bypass breaks"
    ASLR relies on the attacker not knowing any absolute address in the target's address space. A single leaked pointer that lives inside a known object collapses this assumption: because offsets within the object are constant, `base = leaked_pointer - known_offset` recovers the object's base, and from it every address inside that object. The randomization is defeated without any brute force.

The pointer can be disclosed through a format-string vulnerability (`%p`/`%x` reading the stack), an out-of-bounds read, an uninitialized-memory read that surfaces a stale pointer, or a corrupted length/pointer field that creates a memory-read primitive. On Linux, kernel-pointer hardening (`kptr_restrict`, `kallsyms` restriction, hashed pointers) exists precisely to deny these leaks from `/proc` and dmesg.

## Walkthrough

This is a **bypass** technique. Steps:

1. **Obtain a read/disclosure primitive.** Examples: a `printf(user_input)` format-string bug, an OOB array read, or (as in browser exploits) overwriting a typed array's buffer pointer and length to build an arbitrary-read interface reachable from script.
2. **Leak an in-bounds pointer.** Read a value that you know points into a target object — e.g. a saved return address (into the main binary), a libc function pointer (into libc), or a vtable pointer (into a module). In the rh0dev write-up, a vtable pointer is leaked from a manipulated typed-array header, then used to read further memory "without touching any import/export tables."
3. **Compute the base.** Subtract the known static offset of that symbol from the leaked address to get the object's randomized load base.
4. **Derive everything else.** Add fixed offsets to locate functions (`system`, `mprotect`) and ROP gadgets within the now-known image.
5. **Reuse code.** Build a ROP chain "solely [from] gadgets" in the known module, bypassing DEP/NX as well as ASLR.

??? example "Format-string leak (userland)"
    ```
    $ ./vuln "%p %p %p %p %p %p"
    0x7ffd... 0x7f9a3c4a1b40 (nil) 0x401136 ...
    ```
    `0x401136` lies in the main binary's `.text`; subtracting the binary-relative offset of that return site yields the PIE base. `0x7f9a3c4a1b40` lies in libc; subtracting its symbol offset yields the libc base.

!!! warning
    A leaked pointer only de-randomizes the object it points *into*. Leaking a stack address does not reveal libc; you must leak (or chain to) a pointer in each region you intend to use.

Expected result: with the base(s) recovered, the exploit constructs absolute addresses for the rest of its chain, and ASLR/KASLR contributes nothing further.

## Mitigation

- Restrict pointer disclosure: [`kptr-restrict`](kptr-restrict.md), [`kallsyms-address-restriction`](kallsyms-address-restriction.md), and [`hashed-kernel-pointers`](hashed-kernel-pointers.md) deny kernel-pointer leaks via interfaces like `/proc/kallsyms` and dmesg (`%pK`/`%p` hashing).
- Prevent uninitialized/stale pointers from leaking: [`init-on-alloc`](init-on-alloc.md), [`init-on-free`](init-on-free.md), and [`structleak-structure-auto-init`](structleak-structure-auto-init.md).
- Eliminate the disclosure primitive itself (fix the format-string/OOB-read bug); ASLR alone cannot defend against an arbitrary read. Related leak-driven techniques: [`format-string-canary-leak`](format-string-canary-leak.md), [`stack-reading`](stack-reading.md).

## References

- [Fun With Info-Leaks (rh0dev)](https://rh0dev.github.io/blog/2015/fun-with-info-leaks/)
- [On the Effectiveness of Address-Space Randomization, Shacham et al., CCS 2004](https://hovav.net/ucsd/papers/sppgmb04.html)
