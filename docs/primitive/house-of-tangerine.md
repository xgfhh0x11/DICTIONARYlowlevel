# House of Tangerine

> Corrupt the top chunk (wilderness) size so a later oversized request makes `sysmalloc` *free* the old top into the unsorted bin/tcache — turning a heap overflow with no `free()` into a leak + tcache-poisoning primitive.

## Mechanism

!!! note "Invariant: `sysmalloc` frees the *old* top chunk when it extends the heap"
    House of Tangerine is a "freeless" modernization of House of Orange for the
    tcache era. The key allocator behavior it abuses lives in `sysmalloc`:
    when a request cannot be served from the current top chunk and the heap is
    grown (`brk`/`mmap`), glibc places the **old** top chunk back into the
    freelist via `_int_free`, after laying down fenceposts. No user `free()` is
    required.

    To weaponize this the attacker overflows into the top chunk's `size` field
    and shrinks it to a value that still satisfies `sysmalloc`'s validity gate:

    - greater than `MINSIZE`,
    - `PREV_INUSE` (bit 0) set,
    - **page-aligned** (a multiple of `0x1000`) — otherwise glibc aborts with
      *"corrupted top size"* during the `sysmalloc` consistency check.

    Then a request **larger than the forged top size** forces the heap to grow.
    `sysmalloc` carves the new top, fenceposts the old region, and frees the old
    top chunk:

    - If the freed size lands in **tcache/fastbin** range it goes there; if it
      is larger it enters the **unsorted bin**, where its `fd`/`bk` now hold a
      `main_arena` pointer — an **`address-leak` / libc leak** primitive when the
      chunk is read back.
    - Re-corrupting and re-freeing controlled chunks yields **tcache poisoning**:
      with a heap leak to defeat safe-linking (glibc ≥ 2.32), the attacker
      decrypts the encryption key, sets `fd = target XOR (chunk_addr >> 12)`, and
      two allocations later `malloc` returns an arbitrary address.

    Tested on **glibc 2.34 and 2.39** (x86-64, x86, aarch64). Because it needs
    no `free`, it suits "no-delete" CTF/menu binaries.

## Walkthrough

The shellphish/how2heap `glibc_2.39/house_of_tangerine.c` demo (by born0monday
& Sir_X) uses only `malloc` calls plus out-of-bounds writes (`OOB`) — no `free`.

```c
// Sizes chosen so the old top, once freed, becomes a 0x40 tcache chunk.
#define PAGESIZE       sysconf(_SC_PAGESIZE)
#define CHUNK_HDR_SZ   (2*sizeof(size_t))
#define CHUNK_SIZE_1   0x40

// 1) Allocate so our writable chunk sits adjacent to the top chunk header.
char *a = malloc(SIZE_1);          // a few setup chunks bring us up to `top`

// 2) OOB-write the top chunk size: shrink it, keep PREV_INUSE, keep page align.
//    *top_size_ptr = <page-aligned value | 1>;
//    e.g. reduce remaining wilderness to PAGESIZE-(2*MALLOC_ALIGN)-CHUNK_SIZE_1

// 3) Request more than the forged top size -> sysmalloc grows heap and
//    _int_free()s the old top. With the right sizes it lands in tcache/unsorted.
char *grow = malloc(CHUNK_SIZE_3); // forces the old top into a bin

// 4a) LEAK: allocate back the unsorted-bin chunk and read its fd/bk (main_arena).
// 4b) POISON: OOB-write the freed tcache entry's fd. Safe-linking (>=2.32):
//     fd = target ^ (chunk_addr >> 12);   // needs a heap leak for chunk_addr>>12
//     malloc(); malloc();                 // 2nd malloc returns `target`
```

!!! warning "Footguns"
    - **Page alignment of the forged top size is mandatory** on modern glibc.
      A non-page-aligned top size trips *"corrupted top size"* in `sysmalloc`.
    - **Fencepost accounting.** `sysmalloc` subtracts two chunk headers
      (`2*CHUNK_HDR_SZ`, i.e. `0x20`) for fenceposts; the *freed* old-top size is
      `forged_size - fencepost`, so compute target bin sizes from that, not the
      raw forged value.
    - **Safe-linking (glibc ≥ 2.32).** tcache `fd` is XOR-obfuscated with
      `chunk_addr >> 12`. Without a heap leak you cannot forge a usable `fd`;
      the unsorted-bin leak in step 4a typically supplies the libc address, and a
      separate heap leak (or alignment side-channel) supplies the heap base.
    - **No `free`** means tcache `e->key` double-free checks are irrelevant here —
      the chunk is freed by the allocator itself.

??? example "Expected behavior"
    ```text
    [*] old top freed by sysmalloc -> unsorted bin holds main_arena ptr
    [*] leaked libc base: 0x7f....000
    [*] poisoned tcache fd -> target
    [+] malloc() returned attacker target: 0x... == &win
    ```

## Detection

- A top-chunk `size` that is page-aligned *and* smaller than previously observed
  wilderness, followed immediately by an oversized request, is the signature.
- An unsorted/tcache chunk whose `fd` decodes (post safe-linking) to a non-heap
  address indicates poisoning downstream of this primitive.

## Mitigation

- glibc's `sysmalloc` *"corrupted top size"* check (top size must be sane and
  page-aligned) limits, but does not eliminate, the corruption surface.
- Safe-linking (≥ 2.32) forces an additional heap leak before tcache `fd`
  forgery is usable.
- Out-of-line metadata allocators and guard pages between the last chunk and the
  top chunk prevent the overflow into the wilderness header.

## References

- [shellphish/how2heap — glibc_2.39/house_of_tangerine.c](https://github.com/shellphish/how2heap/blob/master/glibc_2.39/house_of_tangerine.c)
- [born0monday — A Journey to the House of Tangerine](https://born0monday.me/posts/house-of-tangerine/)
