# House of Atum

> Free one chunk into both tcache and fastbin and exploit the offset mismatch between their forward pointers (tcache `next` at +0x10, fastbin `fd` at +0x0) to obtain overlapping chunks from very few allocations.

## Mechanism

!!! note
    Introduced at BCTF 2018, House of Atum targets the structural difference in how
    the two single-linked freelists store their forward pointer: tcache reads `next`
    from the chunk's **user-data** offset (`chunk+0x10`), while fastbin reads `fd`
    from the **header** offset (`chunk+0x0`). A single chunk present in *both* bins is
    therefore interpreted at two different offsets, so re-allocation hands back
    chunks that overlap. The boundary crossed is heap allocator integrity: with only
    two usable objects and a UAF/double-free, the offset confusion yields overlapping
    allocations that let the attacker edit a neighbour's `size`, leak libc, and
    finally point an allocation at a sensitive target such as `__free_hook`.

## Walkthrough

Conceptual recipe (glibc 2.27 era, public writeups):

1. With UAF/double-free, free a chunk 7× to fill its tcache bin, then free once more
   so it drops into the fastbin — now present in both bins.
2. Exploit the tcache(`+0x10`) vs fastbin(`+0x0`) pointer-offset mismatch so
   re-allocation produces overlapping chunks.
3. Edit an overlapping chunk's `size` (e.g. to `0x91`) to forge an unsorted-bin
   chunk; free it and read it back to leak a `main_arena` pointer → libc base.
4. Reuse the overlap to poison a freelist `next`/`fd` so the next allocation lands on
   `__free_hook`.
5. Write `system` to `__free_hook`, then `free` a chunk containing `"/bin/sh"`.

!!! warning
    The `+0x10`/`+0x0` offsets and `tcache_entry` layout are specific to the
    tcache-era glibc this targets; the `__free_hook` finale does not apply to glibc
    2.34+ (hooks removed).

## Detection

- glibc's own tcache double-free detection (`tcache_entry.key`, ≥2.29) and fastbin
  "double free or corruption" aborts.
- ASAN/UAF detectors flagging the reuse of a freed chunk in two bins.
- Allocator hardening that aborts on a chunk appearing in multiple freelists.

## Mitigation

- Modern glibc tcache key check and **Safe-Linking** (≥2.32) which encrypts freelist
  `next`/`fd` pointers ([safe-linking-bypass.md](safe-linking-bypass.md)).
- Removal of `__free_hook`/`__malloc_hook` (glibc 2.34).
- Fix the underlying UAF/double-free; use hardened allocators.

## References

- [BCTF 2018 three & House of Atum — Yongheng Chen (Ne0)](https://changochen.github.io/2018-11-26-bctf-2018.html)
- [BCTF2018: house_of_atum — n132](https://n132.github.io/2018/12/09/BCTF-house-of-atum.html)
