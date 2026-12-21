# House of Pie

> A leakless glibc technique that seizes control of the arena's top-chunk pointer via a self-repairing unsorted-bin attack, then brute-forces ASLR to land a one_gadget without any info leak.

## Mechanism

!!! note
    House of Pie (related to House of Roman) targets older, pre-tcache /
    hook-bearing glibc and aims for code execution **without** an information leak,
    even when `stdout` is closed. The core idea is a self-repairing unsorted-bin
    attack that writes a libc address into the arena's top-chunk pointer while
    leaving the unsorted bin reusable, combined with partial-pointer overwrites and a
    brute force over the unknown ASLR nibbles (cited success ~1/4096). The boundary
    crossed is heap allocator integrity plus the probabilistic defeat of ASLR: by
    controlling the top-chunk pointer and partially overwriting a hook target, a
    one_gadget can be reached with fixed probability per attempt.

## Walkthrough

Conceptual recipe (from the public writeup):

1. Heap feng-shui to forge fake size fields and overlapping chunks in/near the main
   arena ([heap-grooming-feng-shui.md](heap-grooming-feng-shui.md)).
2. Fastbin poisoning + partial overwrite to craft a fake chunk pointing into the
   arena.
3. An unsorted-bin attack chosen so the bin **self-repairs** afterward (reusable),
   writing a libc address into the top-chunk pointer.
4. Partial-overwrite a target pointer toward `__malloc_hook`/one_gadget.
5. Brute-force the remaining ASLR bits to trigger the one_gadget.

!!! warning
    This relies on `__malloc_hook` and pre-Safe-Linking fastbin behaviour; it does
    not apply to glibc 2.32+ (Safe-Linking) or 2.34+ (hooks removed). Partial
    overwrites depend on ASLR page alignment.

## Detection

- Repeated crashes/restarts hitting the same code path — the signature of ASLR
  brute-forcing against a forking service.
- Unsorted-bin `bk` writes targeting the arena top, and partial-pointer overwrites
  near `__malloc_hook`.
- Allocator aborts on inconsistent top-chunk size.

## Mitigation

- Modern glibc already neutralises this (hook removal ≥2.34, unsorted-bin integrity
  checks, tcache, Safe-Linking).
- Per-fork ASLR re-randomisation or crash-rate throttling defeats the brute force.
- Full ASLR + PIE consistently enabled.

## References

- [Linux Heap Exploitation — House of Pie (y3a / cppblog)](https://y3a.github.io/2021/11/27/house-of-pie/)
