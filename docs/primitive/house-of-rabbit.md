# House of Rabbit

> Forge a fake free chunk by abusing `malloc_consolidate()`, which merges fastbin chunks without re-validating their size — including a variant whose size field wraps the address space to land in the largest largebin.

## Mechanism

!!! note "Invariant abused"
    The fastbin allocator validates a chunk's size when it is **inserted** into / **removed** from a fastbin (`malloc(): memory corruption (fast)` style checks). But `malloc_consolidate()` — invoked when a large request can't be served or when the top chunk is grown — walks the fastbin lists and *moves* each chunk into the unsorted bin **without re-checking the size against `global_max_fast`**, and follows `fd` links blindly. House of Rabbit injects a forged size (or a forged `fd` pointing at attacker-controlled memory) into a fastbin entry, then triggers consolidation. The allocator treats the forgery as a legitimate free chunk, producing overlapping chunks or, in the advanced form, a chunk that gets sorted into a largebin. Because consolidation trusts size arithmetic, a size field crafted to **wrap around the virtual address space** can be made to satisfy the largebin range check for the largest largebin (`bin[126]`), so the fake chunk is linked there via `fd_nextsize` / `bk_nextsize`.

Applies to glibc **before the consolidation/size hardening of ~2.28**; demonstrated publicly around 2017–2018 (e.g. HITB-XCTF 2018 "mutepig"). Original PoC by *shift-crops*.

## Walkthrough

There are two standard formulations.

### Variant A — overlap via size modification

```c
/* glibc 2.23-ish, conceptual */
a = malloc(0x30); b = malloc(0x30);   /* fastbin-sized */
free(a); free(b);                     /* both in 0x40 fastbin */

/* UAF/overflow: enlarge a's size so it spans b too */
*(size_t*)((char*)a - 8) = 0xa1;      /* 0x41 -> 0xa1 */

malloc(0x1000);                       /* forces malloc_consolidate() */
/* a is moved to unsorted bin at size 0xa0 WITHOUT a size recheck,
   creating a chunk that overlaps b => overlapping-chunks primitive */
```

The consolidated `a` now overlaps later allocations, giving an arbitrary-overlap / type-confusion write.

### Variant B — fake largebin chunk (size wrap)

1. Place a forged chunk in attacker-controlled memory with a `size` chosen so that, after consolidation, the unsorted-bin sorting loop classifies it into the **largest largebin** (`bin[126]`). This requires a size large enough that the largebin index saturates; constructing it typically uses two overlapping size fields (one for the fake chunk, one for a successor chunk positioned `0x10` before it) and a value that wraps in the size arithmetic.
2. Trigger `malloc_consolidate()` (large request), so the fastbin-resident forged chunk is moved to the unsorted bin.
3. Request a chunk larger than anything in the largebins so the unsorted-bin loop sorts the fake chunk into `bin[126]`, wiring up `fd_nextsize` / `bk_nextsize`.
4. The fake largebin chunk is now a staging primitive for a **large-bin attack** or for satisfying a future allocation at an attacker-chosen address.

!!! warning "Footgun: consolidation invariants"
    Consolidation also touches the **next** chunk's `prev_inuse` / `prev_size`. A miscrafted forged chunk that doesn't present a coherent following chunk will crash `unlink`/consolidation. The fake chunk and its successor's size fields must be mutually consistent, which is why the largebin variant lays out two overlapping size words.

??? example "Why this beats a plain fastbin attack"
    A normal fastbin attack needs a real, size-aligned fake chunk at the target. House of Rabbit only needs control of a *size* or *fd* of an already-freed fastbin chunk; consolidation does the rest and never checks the size, so it is "easy to construct an overlap chunk" even when no natural size alignment exists at the target.

## Detection

- A chunk leaving a fastbin via consolidation with a size outside the fastbin range is anomalous.
- Largebin `fd_nextsize`/`bk_nextsize` pointing outside the heap arena indicates a forged largebin chunk.

## Mitigation

- glibc ≥ 2.28 tightened consolidation / `_int_free` size checks.
- Later glibc adds `malloc(): invalid next size` and unsorted-bin integrity checks that catch many forged successor chunks.
- tcache (2.26+) intercepts small frees before they reach the fastbin/consolidation path, reducing the natural opportunity.

## References

- [House of Rabbit — CTF Wiki EN](https://ctf-wiki.mahaloz.re/pwn/linux/glibc-heap/house_of_rabbit/)
- [Original PoC — shift-crops/House_of_Rabbit](https://github.com/shift-crops/House_of_Rabbit)
- [Overview of GLIBC heap exploitation techniques — 0x434b.dev](https://0x434b.dev/overview-of-glibc-heap-exploitation-techniques/)
