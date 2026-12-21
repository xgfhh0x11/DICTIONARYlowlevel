# Dirty PageTable page-table data-only attack

> Make a freed heap object overlap a hardware page-table page, then corrupt a PTE to gain arbitrary physical read/write — a data-only primitive that defeats KASLR, SMAP, SMEP, and CFI.

## Mechanism

Dirty Pagetable turns a heap UAF / double-free / OOB into an *arbitrary physical memory read/write* by causing a freed object to overlap a page-table page, then corrupting a page-table entry (PTE). The key is allocation provenance: last-level user page tables are not from a kmalloc slab — they come from the buddy/page allocator via `__pte_alloc() → pte_alloc_one()`, one 4 KB page per PTE table.

!!! note
    A PTE encodes a physical address in its upper bits plus flags including `_PAGE_PRESENT` and `_PAGE_RW`. By overwriting (or, with increment-only primitives, incrementing) the physical-address field of a PTE while keeping `_PAGE_PRESENT | _PAGE_RW` set, the attacker redirects one of their own userspace virtual pages to attacker-chosen physical memory — kernel `.data`/code or another process's page table — yielding arbitrary physical R/W. No kernel pointers or code are dereferenced, so KASLR, SMAP/PAN, SMEP, and CFI are all bypassed.

## Walkthrough

Per Nicolas Wu's writeup, the chain is:

```
1. Trigger the UAF/double-free on a victim object in some slab.
2. Drain the rest of that slab's objects so the slab page is freed
   back to the page allocator (cross-cache setup).
3. Spray user page tables: mmap many regions and touch them so
   __pte_alloc()/pte_alloc_one() pulls the freed page as a PTE table.
   The dangling/UAF object now overlaps PTE entries.
4. Use the bug's write/increment primitive on the overlapped PTE:
   set the physical-address field to a target physical page and keep
   _PAGE_PRESENT | _PAGE_RW.
5. Read/write the corresponding userspace virtual address — it now
   aliases the chosen physical memory.
6. Locate the right PTE / leak its value with helper objects
   (e.g. seq_operations via procfs), correlating leaked PTE values
   with known physical addresses.
```

For increment-only bugs, fields like `struct file`'s `f_count` (bumped via `dup()`/`fork()`) are positioned to overlap a PTE so repeated syscalls walk the physical-address field upward. Expected result: stable arbitrary physical read/write; escalate by patching kernel code or overwriting credential data to gain root.

## Mitigation

Discussed mitigations: kernel physical-address randomization, read-only user page tables, and hypervisor/TrustZone enforcement of page-table integrity. `SLAB_FREELIST_HARDENED` complicates but does not prevent the slab-grooming step.

## References

- [Dirty Pagetable (Nicolas Wu)](https://yanglingxi1993.github.io/dirty_pagetable/dirty_pagetable.html)
