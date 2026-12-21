# Android Binder use-after-free LPE (CVE-2023-20938)

> An unaligned `offsets_size` makes binder skip object processing but still run the failure cleanup, double-decrementing a `binder_node` ref and freeing it while a transaction buffer still points at it.

## Mechanism

!!! note "When the cleanup path runs for objects the fast path never processed"
    A binder transaction buffer holds a payload plus an array of *object offsets*
    describing embedded `flat_binder_object` entries (binder nodes, handles, fds).
    On success or failure, `binder_transaction_buffer_release()` walks those
    offsets and drops the references each embedded object took.

    CVE-2023-20938 is an asymmetry between the *acquire* path and the *release*
    path under an **unaligned `offsets_size`**. The normal processing loop in
    `binder_transaction()` validates alignment and, on the bad input, **skips the
    for-loop that would have processed (and ref-incremented) the binder objects**,
    jumping to error handling with `failed_at = 0` and `is_failure = true`. But
    `binder_transaction_buffer_release()` then computes `off_end_offset` as the
    *end* of the buffer and, with `buffer_offset` still 0, iterates over and
    "releases" objects whose references were never taken.

    The invariant violated is the refcount pairing: **every decrement must match a
    prior increment on the same object**. Here the release path decrements
    `binder_node->local_strong_refs` for objects the acquire path skipped. With
    two `BINDER_TYPE_BINDER` objects this becomes a controllable double-decrement.
    When `local_strong_refs` underflows to zero, `binder_dec_node_nilocked()`
    returns true and `binder_free_node()` frees the `struct binder_node` — yet a
    `struct binder_buffer` still holds a dangling `target_node` pointer. That is
    the use-after-free, and from there it is a heap-grooming/cross-cache exercise
    to reclaim the freed node with a controlled object and build read + unlink
    primitives.

## Walkthrough

Defensive reconstruction of the AndroidOffSec writeup; not a runnable exploit.

1. Drive a transaction whose `offsets_size` is unaligned and which carries two
   `BINDER_TYPE_BINDER` objects, forcing the skip-then-release imbalance:

```c
/* pseudo: build a BC_TRANSACTION with offsets_size not 8-aligned */
struct flat_binder_object objs[2] = { /* type = BINDER_TYPE_BINDER ... */ };
tr.offsets_size = sizeof(objs) - 4;      /* unaligned -> skip processing loop */
ioctl(binder_fd, BINDER_WRITE_READ, &bwr);
```

2. The failure path runs `binder_transaction_buffer_release()`, double-decrements
   `local_strong_refs`, and `binder_free_node()` frees the `binder_node`. A
   `binder_buffer.target_node` is now dangling.

3. Reclaim the freed `binder_node` (in `kmalloc-128` on the affected GKI kernels)
   with a controlled object. Because Linux 5.10 marks the `eventpoll_epi` cache
   `SLAB_ACCOUNT` (splitting it off from `kmalloc-128`), the exploit uses a
   page-level [cross-cache-attack](cross-cache-attack.md): drain `kmalloc-128`
   slabs back to the page allocator so an `eventpoll_epi` (`struct epitem`) slab
   claims the page.

4. Leak: read the freed node's `ptr`/`cookie` via `binder_thread_read()` to
   recover pointers and defeat KASLR.

5. Unlink/write: reallocate with controlled data and trigger
   `hlist_del(&node->dead_node)` via `BC_FREE_BUFFER`, giving a controlled write;
   then pivot to an arbitrary read by corrupting a `struct file`/`epitem`
   relationship and reading through an ioctl such as `FIGETBSZ`.

??? example "Expected end state (AndroidOffSec exploitation)"
    ```
    [*] crafted unaligned transaction -> binder_node local_strong_refs underflow
    [+] binder_node freed, binder_buffer.target_node dangling
    [+] kmalloc-128 page reclaimed by eventpoll_epi (epitem) via cross-cache
    [+] leaked node ptr/cookie -> KASLR defeated
    [+] hlist_del unlink -> controlled write
    [+] arbitrary kernel read via epitem/file confusion
    [+] root + SELinux bypass
    ```

## Detection

- KASAN catches the `binder_node` use-after-free with a free stack through
  `binder_free_node` ← `binder_transaction_buffer_release`.
- Binder transactions with non-8-byte-aligned `offsets_size` are abnormal and
  cheap to flag at the driver boundary.
- A burst of `kmalloc-128` frees followed by epoll (`epitem`) allocation pressure
  is the cross-cache grooming footprint.

## Mitigation

- Apply the **2023-02-01** Android security patch level; note the initial fix was
  incomplete and the related `binder_transaction_buffer_release` hardening
  (CVE-2023-21255) landed in the **July 2023** bulletin — patch through July 2023.
- SLAB account separation, freelist randomization, and page-allocator hardening
  raise the cost of the cross-cache reclaim.

## References

- [Attacking Android Binder: Analysis and Exploitation of CVE-2023-20938 (Android Offensive Security)](https://androidoffsec.withgoogle.com/posts/attacking-android-binder-analysis-and-exploitation-of-cve-2023-20938/)
- [CVE-2023-20938 (cvedetails)](https://www.cvedetails.com/cve/CVE-2023-20938/)
- [Android Binder Attack Matrix: CVE-2023-20938 UAF details (Utkarsh)](https://medium.com/@utkarshcodes/android-binder-attack-matrix-cve-2023-20938-cve-2023-21255-uaf-details-article-1-4cc2eb3919f9)
