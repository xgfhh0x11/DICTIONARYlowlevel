# watch_queue OOB write "Blue Klotski" (CVE-2022-0995)

> An inconsistent bit-width bounds check in the `watch_queue` notification *filter* code lets a filter type in the gap range bypass allocation sizing yet still be accepted, producing a slab out-of-bounds bit-set write that public exploits groom into a page-level use-after-free for local privilege escalation.

!!! warning "CVE attribution — read this first"
    This entry's alias list inherited **CVE-2021-3573**, but that identifier is the
    Bluetooth **HCI socket use-after-free** (`hci_sock_bound_ioctl()` race with
    `hci_unregister_dev()`) — a *different* bug class and subsystem. The
    `watch_queue` filter-notification **OOB write** described here is **CVE-2022-0995**,
    confirmed against NVD/vendor advisories and the Quarkslab write-up. We use
    **CVE-2022-0995** as the authoritative identifier and flag the alias discrepancy
    rather than silently conflating the two. (CVE numbers were not invented; both were
    fetched and disambiguated.)

## Mechanism

!!! note
    `watch_queue_set_filter()` validates user-supplied filter entries in two places
    that disagree on the bit width of the `type_filter` bitmap. One loop bounds the
    type against `sizeof(type_filter) * 8` (bits-per-byte) while the actual set uses a
    `BITS_PER_LONG`-scaled limit, so a filter `type` in the **gap between the two
    limits** slips past the accounting that sizes the allocation yet is still treated
    as in-range by `__set_bit(type, type_filter)`. The invariant crossed: "every bit
    index that gets set was counted when sizing the bitmap." The result is a
    **`__set_bit` write past the end of the allocated `watch_type_filter` object** — a
    controlled single-bit out-of-bounds write in a small kmalloc slab.

A one-bit OOB set is weak on its own; its power comes from *what sits next to it*. If
the overflowed object is groomed adjacent to a structure holding a kernel pointer
(public work places it near a `pipe_buffer`), flipping a single bit in that pointer
re-aims it.

## Walkthrough

High-level reproduction following the public Quarkslab "PageJack" analysis
(conceptual fragments only — no offsets or gadgets):

1. **Trigger the mismatch.** Submit a watch-queue filter whose `type` lands in the
   gap range so it passes the second loop but was never sized for, causing
   `__set_bit` to flip one bit just beyond the small-slab object.
2. **Groom the neighbour.** Spray so a `pipe_buffer` (holding a `page` pointer) lands
   immediately after the filter object — see
   [heap-grooming-feng-shui](../primitive/heap-grooming-feng-shui.md) and
   [kernel-low-fragmentation-heap-exploitation](kernel-low-fragmentation-heap-exploitation.md)
   for the shaping discipline.
3. **Bit-flip the pointer.** The OOB `__set_bit` flips one bit of the adjacent
   `pipe_buffer.page`, making it alias a *different* physical page — now two pipes
   reference the same page.
4. **Manufacture a page UAF.** Free one pipe; the page is returned while the second
   pipe still holds a live reference, yielding a page-level use-after-free
   (the [page-uaf](page-uaf.md) / [puaf-primitive](puaf-primitive.md) shape).
5. **Reclaim and escalate.** Spray the freed page with a target object and edit it
   through the surviving reference to flip privilege-relevant fields, finishing in a
   root shell (see [page-spray](page-spray.md)).

??? example "Two-limit disagreement, in spirit"
    ```c
    /* loop A — accounting/size: limit ~= sizeof(type_filter) * 8   */
    /* loop B — apply: limit ~= sizeof(type_filter) * BITS_PER_LONG */
    __set_bit(tf[i].type, wfilter->type_filter); /* type in the gap => OOB */
    ```
    The fix makes both loops agree on the same upper bound so no accepted bit index
    can exceed the sized bitmap.

## Detection

- **Source audit:** flag any bitmap code where the *bounds-check* multiplier differs
  from the *allocation/sizing* multiplier (`* 8` vs `* BITS_PER_LONG`) — the
  signature of this off-by-bit-width class. Search the tree for paired loops over
  user-supplied indices feeding `__set_bit`.
- **Runtime / hardening:** with `CONFIG_SLAB_FREELIST_HARDENING` and redzoning
  (KASAN in test fleets, or production SLUB debug on canary hosts), the OOB
  `__set_bit` corrupts redzone/adjacent metadata and is caught as slab corruption.
- **Behavioural:** the exploit drives heavy `pipe()`/filter churn and an unusual
  burst of watch-queue filter syscalls from an unprivileged process; pairing
  watch-queue usage telemetry with a sudden cred/uid transition is a strong signal.
- **General:** as with any page-UAF LPE, monitoring for a process credential change
  with no legitimate setuid path remains the most reliable backstop.

## Mitigation

- **Patch:** fixed upstream by making the filter loops use a consistent bound so an
  accepted `type` can never index past the sized `type_filter` bitmap; merged into
  stable trees (fixed before 5.17 release; backported widely). Update to a patched
  kernel.
- **Attack-surface reduction:** `watch_queue` is reachable via keyring/pipe
  notification interfaces; where unused, kernels built without
  `CONFIG_WATCH_QUEUE` remove the surface entirely.
- **Defence-in-depth:** SLUB freelist hardening, randomised freelists, and
  `init_on_free`/`init_on_alloc` raise the cost of the page-spray/reclaim step;
  `vm.unprivileged_userfaultfd=0` and similar reduce the grooming primitives this
  class of exploit leans on.

## References

- [PageJack in Action: CVE-2022-0995 exploit (Quarkslab)](https://blog.quarkslab.com/pagejack-in-action-cve-2022-0995-exploit.html)
- [CVE-2022-0995 — Ubuntu security tracker](https://ubuntu.com/security/CVE-2022-0995)
- [CVE-2022-0995 — GitHub Advisory GHSA-q5p3-3mpm-hppr](https://github.com/advisories/GHSA-q5p3-3mpm-hppr)
- [CVE-2021-3573 (Bluetooth HCI UAF, distinct bug) — NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-3573)
