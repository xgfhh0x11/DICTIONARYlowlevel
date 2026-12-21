# mremap() TLB issue (CVE-2018-18281)

> Since Linux 3.2, `mremap()` flushed the TLB *after* dropping the page-table lock; a concurrent `ftruncate()` can free a page during that window, leaving a stale TLB entry that still maps the now-freed (and reallocated) physical page — a use-after-free of physical memory reachable from userspace.

## Mechanism

!!! note "Why it works"
    The **TLB** caches virtual→physical translations. The kernel's safety rule for
    moving/removing page-table entries is: *remove the PTE, keep a reference to the
    physical page, flush the TLB, and only then drop the reference.* If you drop the
    page reference (allowing the page to be freed) **before** flushing the TLB, any
    CPU that still has the old translation cached can read/write the physical frame
    after it has been recycled.

    `mremap()` relocates a VMA's PTEs:

    ```text
    mremap() -> move_vma() -> move_page_tables() -> move_ptes()
    ```

    `move_ptes()` uses `ptep_get_and_clear()` to atomically read-and-clear each
    source PTE, writes it at the destination, then **released the page-table lock
    before flushing the TLB**. Crucially, `mremap()` only holds `mmap_sem` — which
    does **not** prevent preemption and does **not** block the page-cache
    truncation path.

    A concurrent `ftruncate()` that shrinks a file walks the same address space's
    page tables holding only **page-table locks** (not `mmap_sem`). So `ftruncate()`
    can race `mremap()`: it removes/frees pages that `mremap()` has already cleared
    from the source PTEs but **not yet flushed from the TLB**. The page goes back to
    the per-CPU page allocator and is reallocated, while a stale TLB entry on the
    racing CPU still points at it.

    Through that stale entry, userspace can:

    - **read** the freed page's *new* contents after it is reused (info leak), and
    - **write** through it to corrupt whatever object now owns the frame.

    The window is normally tiny, but on **CONFIG_PREEMPT** kernels (e.g., the Pixel
    2's 4.4 branch) the task can be preempted *after* unlocking but *before* the
    flush, widening it to milliseconds — long enough to drive deterministically.
    Jann Horn reported and tested the bug.

## Walkthrough

!!! warning "Authorized testing only"
    Reproduce only on a kernel/VM you own. The technique below paraphrases Project
    Zero's analysis and PoC strategy; it is a race, so success depends on scheduling.

**1. Identify the unflushed-TLB window.** The vulnerable ordering is in
`move_ptes()`: PTEs are cleared and re-installed, then the lock is dropped, then
(too late) the TLB is flushed. The job is to free a source page during the gap.

**2. Set up controlled preemption.** Project Zero's PoC pins the racing tasks to a
single core and lowers the `mremap()` task's priority so it yields readily:

```c
// pin processes to one CPU and run the mremap task at idle priority
cpu_set_t set; CPU_ZERO(&set); CPU_SET(0, &set);
sched_setaffinity(0, sizeof(set), &set);
struct sched_param sp = {0};
sched_setscheduler(0, SCHED_IDLE, &sp);   // yields to any higher-prio task
```

**3. Detect page-table allocation via procfs.** Poll the `VmPTE` field to learn
when `mremap()` has allocated destination page tables (i.e., it is in the right
phase to race):

```sh
$ grep VmPTE /proc/self/status
VmPTE:        24 kB
```

**4. Trigger the race.** With `mremap()` paused mid-operation (preempted after
unlock, before flush), call `ftruncate()` on the file backing the source pages to
free them; a pipe write is used to wake the higher-priority task at the precise
moment. The freed page is then reallocated from the *cold* end of the per-CPU
freelist.

**5. Detect the stale mapping and reuse the frame.** Read repeatedly through the
old virtual address; when the freed frame is reallocated to a target page-cache
page (Project Zero targeted `libandroid_runtime.so`'s
`nativeForkAndSpecialize()` used by zygote), the stale TLB entry exposes — and
lets you overwrite — that page, yielding code injection into a privileged process.

```text
Observable success: reads through the old VA return contents that no longer
belong to the mremap'd region (the reused frame), and writes through it
persist into the reallocated page.
```

## Detection

- The race is silent by design; on instrumented kernels, mismatches between
  TLB state and PTE state are not normally reported. Detection is practical at the
  *behavioral* level: an unprivileged process tightly interleaving `mremap()`,
  `ftruncate()`, `SCHED_IDLE` affinity pinning, and `/proc/self/status` `VmPTE`
  polling is an anomalous pattern.
- KASAN may catch the use of the reused frame in some reclaim paths.

## Mitigation

- **Patch:** fixed in **4.9.135, 4.14.78, 4.18.16, and 4.19** via upstream commit
  `eb66ae030829605d61fbef1909ce310e29f78821` ("mremap: properly flush TLB before
  releasing the page"). The fix moves `flush_tlb_range()` to run **before** the
  destination page-table lock is released:

  ```c
  // ... after moving the PTEs ...
  if (force_flush)
      flush_tlb_range(vma, old_end - len, old_end);
  if (new_ptl != old_ptl)
      spin_unlock(new_ptl);          // TLB now flushed BEFORE unlock
  ```

  Jann Horn noted the flush must precede releasing not just the *source* lock but
  also the *destination* page-table lock. `move_ptes()`, `move_huge_pmd()`, and
  `move_page_tables()` were adjusted accordingly.
- The bug only existed on kernels after commit `5d1904204c99` (Nov 2016) that
  introduced the delayed-flush optimization; pre-2016 kernels were not affected.

## References

- [Project Zero — Taking a page from the kernel's book: A TLB issue in mremap()](https://projectzero.google/2019/01/taking-page-from-kernels-book-tlb-issue.html)
- [torvalds/linux commit eb66ae0 — mremap: properly flush TLB before releasing the page](https://github.com/torvalds/linux/commit/eb66ae030829605d61fbef1909ce310e29f78821)
