# Tcache Metadata Hijacking

> Corrupt the `tcache_perthread_struct` control structure — its `counts[]` and `entries[]` arrays, or the in-chunk `e->next` heads they point at — so the allocator's own metadata directs the next `malloc()` to an attacker-chosen address.

## Mechanism

!!! note "Invariant abused: the allocator trusts its per-thread bookkeeping struct unconditionally"
    glibc keeps each thread's tcache state in a single heap-resident control
    structure that lives as the very first chunk on the thread's arena:

    ```c
    typedef struct tcache_perthread_struct
    {
      uint16_t      counts[TCACHE_MAX_BINS];     /* TCACHE_MAX_BINS == 64 */
      tcache_entry *entries[TCACHE_MAX_BINS];
    } tcache_perthread_struct;
    ```

    Two fields gate every fast-path allocation: `counts[i]` is believed to be
    the number of ready chunks in bin `i`, and `entries[i]` is the believed head
    of that bin's singly linked free list. `tcache_get()` performs only a minimal
    `tc_idx` range check before popping `entries[i]` and decrementing
    `counts[i]`; it does **not** re-derive these values from any trusted source.

    *Metadata hijacking* targets this STRUCTURE rather than a single freed chunk.
    Plain `tcache-poisoning` forges the `next` link of one freed chunk so the
    *second* allocation is redirected. Metadata hijacking instead rewrites the
    `entries[]` heads and `counts[]` of the control struct directly — the list
    *heads* are stored raw (only in-chunk `next` links are mangled by
    Safe-Linking's `PROTECT_PTR`), so overwriting `entries[i]` aims the *next*
    pop of that size class at any address, for as many size classes at once as
    the attacker chooses. Bumping `counts[i]` convinces the allocator a bin is
    non-empty so it takes the tcache path instead of falling through to slower,
    better-checked code.

## Walkthrough

High-level reproduction, following the public CTF-Wiki tcache material. The
`tcache_perthread_struct` is the first chunk on the heap (size `0x290` on
64-bit), so any early UAF, linear overflow, or a poisoning that returns a
pointer *to* the struct yields a write handle over the metadata.

```c
// 1. Obtain a write handle to the control struct (conceptual):
//    e.g. reclaim the very first allocation, or poison a freed 0x290
//    chunk's next to return the heap base.
uint16_t  *counts  = (uint16_t*)tcache_struct;        /* counts[64]  */
void     **entries = /* entries array follows counts in the struct */;

// 2. Forge a bin: claim one ready chunk and set its head.
counts[idx]  = 1;              // pretend bin `idx` is non-empty
entries[idx] = (void*)target;  // head -> arbitrary address (UNMANGLED)

// 3. Allocate: tcache_get pops `target` directly.
void *p = malloc(size_for(idx));   // returns `target`
```

The redirected pointer is returned with no heap leak required for that first
pop, because the list *head* in `entries[]` is not run through `PROTECT_PTR`.

??? example "Why it generalizes to a global primitive"
    Setting `counts[i]`/`entries[i]` for several `i` lets a single corruption of
    the control struct service many distinct `malloc(size)` requests, each at a
    chosen address — effectively turning malloc into an arbitrary-address
    allocator rather than a one-shot redirect. This is the conceptual edge over
    plain poisoning, and it pairs naturally with a follow-on
    [arbitrary-write primitive](arbitrary-write-primitive.md).

!!! warning "Residual checks still apply"
    `tcache_get()` enforces `aligned_OK` on the popped head; a misaligned forged
    address raises `malloc(): unaligned tcache chunk detected`. Forged heads must
    be 16-byte aligned, and the tcache key/`counts` consistency checks added in
    later glibc raise the cost of clumsy corruption.

## Detection

- Heap allocators returning pointers outside any known mapped heap range, or
  two live allocations aliasing the same address, surface in ASan/heap-debug
  tooling (`AddressSanitizer`, glibc `MALLOC_CHECK_`, electric-fence).
- Abort strings in process logs/cores: `malloc(): unaligned tcache chunk
  detected`, `free(): invalid pointer`, or tcache-key abort messages indicate
  metadata tampering at runtime.
- EDR/telemetry: a `malloc()`-derived pointer that lands in `.bss`, the GOT,
  the stack, or `__free_hook`/`__malloc_hook` region, immediately followed by a
  write through it, is a strong anomaly. Correlate crashes inside `tcache_get`
  / `_int_malloc` in collected backtraces.
- Fuzzing/CI: run targets under ASan; UAF and overflow that reach the first
  heap chunk are reliably caught before they become a primitive.

## Mitigation

- **Safe-Linking** (glibc ≥ 2.32) mangles in-chunk `next` pointers but does
  **not** protect the `entries[]` heads in the control struct — defenders should
  not assume it stops this path.
- `aligned_OK` and the tcache **key** field (glibc ≥ 2.29) catch a class of
  forged/double-freed entries; keep glibc current.
- Compile with `-D_FORTIFY_SOURCE=2`, enable ASan/MTE in testing, and fix the
  root-cause UAF/overflow — the metadata struct is only reachable through one.
- Heap hardening that isolates allocator metadata (guard pages, out-of-line
  metadata as in hardened allocators) raises the cost; upstream glibc does not
  isolate the perthread struct.

## References

- [glibc malloc.c — tcache_perthread_struct / tcache_get / tcache_put](https://github.com/bminor/glibc/blob/glibc-2.35/malloc/malloc.c)
- [CTF-Wiki — tcache attack (perthread struct hijack)](https://ctf-wiki.org/pwn/linux/user-mode/heap/ptmalloc2/tcache-attack/)
- [shellphish how2heap — tcache poisoning / house of botcake](https://github.com/shellphish/how2heap)
