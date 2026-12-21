# PageJack page-level UAF

> Pivot an out-of-bounds/UAF/double-free bug into corrupting a slab object's `struct page *` field, free that 4 KB physical page while keeping a dangling reference, re-spray critical objects onto the page, then read/write them directly — a data-only primitive that needs no KASLR leak and bypasses object-level cross-cache mitigations.

## Mechanism

!!! note
    A `struct page` (0x40 = 64 bytes on recent kernels) describes exactly one 4 KB
    physical page. Many slab objects hold a `struct page *` "page-mapping" field
    (`pipe_buffer->page`, `bio_vec->bv_page`, `configfs_buffer->page`, …). PageJack's
    invariant: if you corrupt one of these pointers so two objects reference the **same**
    physical page, then free one — the page returns to the buddy allocator, but the
    surviving object still reads/writes it. Re-spraying a dedicated cache (e.g. `cred`,
    `file`) makes the buddy allocator hand that *same* page to the victim slab. Now the
    dangling page-mapping object reads/writes the victim objects byte-for-byte.

    This collapses the usual exploit chain — *pivot → KASLR bypass → cross-cache →
    corrupt target* — down to *pivot → corrupt target*. No KASLR leak is needed because
    the primitive works in physical-page space, and it bypasses `SLAB_VIRTUAL` because
    that mitigation isolates slab *virtual* ranges, not the underlying physical page.

The "Page UAF" primitive is bug-class-agnostic: it can be reached from an invalid-write
(OOB, UAF write) by corrupting a `page*`, or from an invalid-free (double free) by
freeing the page-owning object. See
[page-level-heap-feng-shui](page-level-heap-feng-shui.md) for the page grooming and
[page-uaf](page-uaf.md) / [page-spray](page-spray.md) for the reclaim mechanics.

## Walkthrough

PageJack's five generic steps (Black Hat USA 2024, Qian et al.):

```text
Step 1  Layout: groom the vulnerable object adjacent to objects that hold a struct page*
        (e.g. two pipe_buffer objects, each pointing at its own 4 KB page).
Step 2  Corrupt: trigger the OOB/UAF write to tamper a neighbouring page* pointer so it
        aliases another struct page. Because sizeof(struct page)==0x40, zeroing the last
        byte of the pointer is often enough (succeeds if it was 0x40/0x80/0xC0; if it was
        already 0x00 the change is a no-op, no harm done) — no KASLR needed.
Step 3  Page UAF: free the 4 KB physical page (e.g. close one pipe) — buddy allocator
        reclaims it, but the aliasing dangling pointer still reads/writes it.
Step 4  Spray: allocate many critical objects (file, cred, ...) so the freed page is
        reclaimed as a slab page of the dedicated victim cache.
Step 5  R/W: read/write the whole 4 KB page through the dangling page pointer using the
        kernel's struct-page-based interfaces (copy_page_from_iter / copy_page_to_iter).
```

Concrete instance — CVE-2022-0995 (watch_queue `watch_queue_set_filter` OOB
`__set_bit`):

```c
/* OOB set_bit: filter.type is bounds-checked against 0x400 at populate/set_bit
 * time but only against 0x80 elsewhere, giving a controlled out-of-bounds bit set. */
__set_bit(q->type, wfilter->type_filter);   /* writes past type_filter */
```

The exploit flips the 6th bit of a neighbouring `pipe_buffer->page`, making two
`pipe_buffer`s point at the **same** `struct page` (`0xff..40`). Closing one pipe frees
that physical page (page UAF). Spraying `struct file` for `/etc/passwd` or a SUID binary
reclaims the page; writing through the surviving `pipe_buffer` flips the target
`file->f_mode` to writable → edit the file → root.

??? example "Why no KASLR bypass is required"
    The corruption in Step 2 only needs to truncate the low byte(s) of an existing,
    already-valid kernel `struct page *` so it lands on an adjacent `struct page` —
    the high bits (the randomized kernel base) are inherited from the pointer that is
    already there. The attacker never needs to *know* the absolute address, only to
    nudge a known-good pointer by a multiple of `sizeof(struct page)`.

## Mitigation

`CONFIG_SLAB_FREELIST_RANDOM` does not address it; `SLAB_VIRTUAL` (which prevents
object-level cross-cache by never reusing a slab's virtual range for another cache) is
explicitly bypassed because PageJack operates on physical pages via `struct page`. CFI
does not stop it either, as it is a data-only attack (it corrupts `f_mode`, not a code
pointer). Hardening that re-validates page ownership on reclaim, or that scrubs/poisons
freed pages before buddy reuse, raises the bar.

## References

- [PageJack: A Powerful Exploit Technique With Page-Level UAF (Black Hat USA 2024)](https://i.blackhat.com/BH-US-24/Presentations/US24-Qian-PageJack-A-Powerful-Exploit-Technique-With-Page-Level-UAF-Thursday.pdf)
- [A novel page-UAF exploit strategy (Phrack 71:13)](https://phrack.org/issues/71/13)
- [Page-UAF exploit collection (Lotuhu/Page-UAF)](https://github.com/Lotuhu/Page-UAF)
