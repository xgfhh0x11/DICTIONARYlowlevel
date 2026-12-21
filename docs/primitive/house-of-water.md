# House of Water

> Forge a fake chunk over the on-heap `tcache_perthread_struct` and reclaim it, gaining direct control of all tcache counts/entries — which are *not* protected by safe-linking — for a leakless path to arbitrary allocation.

## Mechanism

!!! note "Invariant: tcache *metadata* lives on the heap and is unprotected by safe-linking"
    glibc stores its per-thread tcache bookkeeping not in libc but in a
    heap-resident `tcache_perthread_struct` (a `0x290` chunk, the first
    allocation in the arena):

    ```c
    typedef struct tcache_perthread_struct {
        uint16_t      counts[TCACHE_MAX_BINS];   // 64 bin counts
        tcache_entry *entries[TCACHE_MAX_BINS];  // 64 head pointers
    } tcache_perthread_struct;
    ```

    Two properties make this the heart of the House of Water (udp / Blue Water,
    PotluckCTF 2023 "Tamagoyaki"):

    1. **Safe-linking does not cover the struct.** Safe-linking XOR-obfuscates
       the `fd` link *inside* a chunk on the freelist
       (`e->next = ptr ^ (chunk_addr >> 12)`), but the `entries[]` pointers in
       `tcache_perthread_struct` are stored **raw**. Whoever controls this struct
       controls every tcache bin head with plain pointers — **no heap leak
       needed to forge them**.

    2. **The counts/entries boundary can be made to look like a chunk header.**
       Freeing chunks into chosen bins writes specific `counts[]` values; e.g.
       freeing one `0x3e0` and one `0x3f0` chunk leaves `0x0001_0001` at the end
       of `counts`, while adjacent `entries[]` pointers supply `fd`/`bk`. Read
       together at the right offset this synthesizes a **fake unsorted-bin chunk
       header** of size `~0x10000` with `PREV_INUSE` set, *overlapping* the
       tcache struct.

    The attacker links this fake chunk into the unsorted bin via a **partial
    (LSB / 2-byte) overwrite** of a bin pointer — only the low bits change, so
    just a few ASLR bits must be guessed (the challenge leaks ~8 bits to make it
    deterministic). The next `malloc` of the matching size returns the fake
    chunk, i.e. **the entire `tcache_perthread_struct`**. From there the attacker
    writes raw `entries[]` to point tcache bins at `stdout`/libc, leaking and
    pivoting (commonly into [House of Apple 2](house-of-apple.md) / FSOP).
    Effective on **glibc 2.32–2.39+** precisely because it sidesteps safe-linking.

## Walkthrough

This is an architecture-shaped technique (the exact chunk sizes depend on the
target's `tcache_perthread_struct` layout). The phases below follow the
corgi.rip and Axura writeups.

```text
Phase 1 — forge the fake header over tcache metadata
  * malloc/free chunks of sizes (e.g. 0x3e0, 0x3f0, ...) so the written
    counts[] + entries[] bytes read as: size=0x10000 | PREV_INUSE, sane fd/bk.

Phase 2 — get a chunk into the unsorted bin overlapping the struct
  * Fill the relevant tcache bin (7 frees) so a further free spills to the
    unsorted bin, placing a real unsorted chunk adjacent to the fake header.

Phase 3 — LSB / 2-byte partial overwrite
  * Overwrite only the low 2 bytes of an unsorted bin fd/bk so it links the
    fake (tcache-struct) chunk. ~4 bits of bruteforce per write; the program's
    "tiny leak" (8 bits of ASLR) makes this reliable.

Phase 4 — reclaim and own tcache
  * malloc() of the fake chunk's size returns the tcache_perthread_struct.
    Now write raw entries[] (no safe-linking!) to point a bin at &stdout / libc.

Phase 5 — leak + RCE
  * Allocate over stdout, corrupt _IO_FILE buffering fields to leak libc,
    then file-stream-oriented programming (House of Apple 2) -> control flow.
```

!!! warning "Footguns"
    - **Layout sensitivity.** The fake header is synthesized from `counts[]`
      values; the exact sizes you free to produce `0x0001_0001` (and a sane
      `fd`/`bk`) depend on `TCACHE_MAX_BINS` and struct offsets for your glibc.
      Verify in gdb against the real `tcache_perthread_struct`.
    - **Partial overwrite ASLR bits.** A 1-byte overwrite is deterministic but
      too coarse; a 2-byte overwrite needs ~4 bits guessed. The technique pairs
      with a small (≈8-bit) leak to avoid bruteforce, hence "leakless" refers to
      *no libc/heap pointer leak*, not zero information.
    - **Entries are raw, fd-in-chunk is not.** Do not safe-link the values you
      write into `entries[]` — they are consumed as direct pointers. The
      obfuscation only applies to a chunk's own in-band `fd` once it is freed.

??? example "tcache struct overlap in gdb"
    ```text
    pwndbg> p *(struct tcache_perthread_struct*)(heap_base+0x10)
      counts  = {..., [0x3e]=1, [0x3f]=1, ...}   # 0x0001_0001 at the boundary
      entries = {..., 0x...560, 0x...570, ...}   # raw, unprotected head ptrs
    pwndbg> x/4gx heap_base+<fake_hdr_off>
      0x...: 0x0000000000010001  0x0000... (fd)  # reads as size|PREV_INUSE
    ```

## Detection

- An unsorted-bin `fd`/`bk` linking into the very first arena chunk (the
  `tcache_perthread_struct` region) is anomalous.
- tcache `entries[]` heads pointing at libc structures (`_IO_2_1_stdout_`) rather
  than heap chunks signal post-exploitation control of the struct.

## Mitigation

- The structural fix would be protecting `tcache_perthread_struct` metadata
  (e.g. guard/encoding on `entries[]`); upstream glibc still stores it raw, so
  safe-linking alone does **not** stop this.
- FSOP hardening (`_IO_FILE` vtable validation, `_IO_obstack`/`wide_data`
  checks) raises the cost of the Phase 5 pivot.
- Out-of-line / guarded allocator metadata defeats forging a fake header over
  the struct.

## References

- [corgi.rip — Leakless Heap Exploitation: The House of Water](https://corgi.rip/posts/leakless_heap_1/)
- [Axura — House of Water](https://4xura.com/pwn/house-of-water/)
