# House of Muney

> Corrupt an mmap'd chunk's size so `munmap` unmaps part of libc, reclaim that region with a fresh `mmap`, and forge the dynamic-symbol tables (`.gnu.hash`/`.dynsym`/`.dynstr`) to hijack the next symbol resolution — leaklessly and deterministically.

## Mechanism

!!! note "Invariant abused"
    Allocations above `M_MMAP_THRESHOLD` (default `0x20000` / 128 KB) are served directly by `mmap`, not the main heap, and freed by `munmap_chunk` → `munmap`. The amount unmapped is taken straight from the chunk's **own size field** with essentially no cross-check against the original mapping length. If a write primitive grows that size (keeping `IS_MMAPPED` set and page alignment of `prev_size + size`), `free()` unmaps a larger range than was allocated — including adjacent **read-only libc sections** such as `.gnu.hash`, `.dynsym`, and `.dynstr`.

    Because the kernel reuses freshly-unmapped low addresses, a follow-up `mmap` of the same size lands back on top of the hole, handing the attacker writable memory where libc's symbol-resolution structures used to be. The technique is **leakless**: it never reads a libc address. It forges the GNU-hash bloom filter, buckets, and chain plus an `Elf64_Sym` whose `st_value` points at `system`/a one-gadget, so the *next* lazy resolution of an as-yet-unresolved libc function returns attacker-chosen code. All offsets are page-relative, so it is independent of ASLR.

## Walkthrough

Demonstrated against **glibc 2.31** (the public PoC targets that version; the idea generalizes wherever mmap'd chunks and lazy resolution coexist).

1. **Obtain an mmap'd chunk.** Allocate ≥ `0x20000` so malloc returns an `mmap` mapping placed adjacent to the libc mappings:

   ```c
   void *p = malloc(0x21000); // served by mmap, near libc
   ```

2. **Corrupt the size to overlap libc.** Using a heap/overflow write primitive, enlarge the chunk size so it spans forward into libc's `.gnu.hash`/`.dynsym`. The new size must keep the `IS_MMAPPED` bit set and `prev_size + size` must remain page-aligned:

   ```c
   // new_size ~= bytes_to_libc + bytes_to_cover_dynsym, page aligned, IS_MMAPPED set
   set_chunk_size(p, new_size | IS_MMAPPED);
   ```

3. **Free → munmap the libc region.** Freeing the chunk calls `munmap_chunk`, which `munmap`s the inflated range, **unmapping the targeted libc symbol tables**. Any later access to that range would fault — until it is reclaimed.

   ```c
   free(p); // munmap() removes .gnu.hash / .dynsym of libc
   ```

4. **Reclaim the hole.** Request the same size again; the kernel hands back the just-unmapped low address. The attacker now writes into the region that backs symbol resolution.

   ```c
   void *q = malloc(0x21000); // remaps over the old libc symbol-table pages
   ```

5. **Forge the dynamic-symbol structures.** Reconstruct enough of `l_gnu_bitmask` (bloom filter), `l_gnu_buckets`, `l_gnu_chain_zero`, and an `Elf64_Sym` so the lookup for the target function succeeds, with `st_value` redirected:
   - bloom filter bits set so the pre-filter passes;
   - bucket/chain entries matching the target's GNU hash via `((*hasharr ^ hash) >> 1) == 0`;
   - the symbol's `st_value` = offset of `system` (or a gadget).

6. **Trigger resolution.** Call a libc function that has **not yet been resolved** (lazy binding only resolves on first call). The corrupted chain resolves it to `system`, yielding code execution with no leak.

!!! warning "Footguns"
    - The hijacked function **must not have been called before** — once resolved, the GOT is filled and the forged tables are never consulted.
    - Offsets are page-relative; if they are wrong they are usually off by whole page multiples. Align everything to `0x1000`.
    - You must keep `IS_MMAPPED` set and the size page-aligned, or `munmap_chunk` rejects/mis-sizes the unmap.

## Detection

- An mmap'd chunk whose size field exceeds its original mapping length.
- A second mapping appearing exactly over a previously-mapped libc region.
- Symbol resolution succeeding for a function whose `.dynsym` entry now resides in writable, recently-mmap'd memory.

## Mitigation

- Full RELRO / `LD_BIND_NOW`: eager binding resolves all symbols at startup, so no lazy resolution remains to hijack.
- Hardened/checked `munmap_chunk` that validates the unmap length against the recorded allocation defeats the size-inflation step.

## References

- [mdulin2/house-of-muney (PoC + README)](https://github.com/mdulin2/house-of-muney)
- [House of Muney — Leakless Heap Exploitation (Maxwell Dulin)](https://maxwelldulin.com/BlogPost/House-of-Muney-Heap-Exploitation)
- [House of Muney — Axura](https://4xura.com/binex/heap/house-of-muney/)
- [Overview of GLIBC heap exploitation techniques — 0x434b](https://0x434b.dev/overview-of-glibc-heap-exploitation-techniques/)
