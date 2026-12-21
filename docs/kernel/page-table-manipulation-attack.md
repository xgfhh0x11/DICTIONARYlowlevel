# Page table manipulation attack (PTMA)

> A data-only attack that makes attacker-controlled bytes overlap a hardware page-table page, then edits a Page Table Entry (PTE) to forge an arbitrary physical mapping — bypassing DEP/NX, SMEP, SMAP, and CFI without any code execution.

## Mechanism

!!! note
    A hardware page table is just memory: each PTE is a 64-bit word holding a physical frame
    number (PFN) plus permission/status flags. The CPU walks these entries on every access, so
    **if you can write one PTE, you can remap a virtual page to any physical frame you choose.**
    PTMA exploits this invariant: the kernel never re-validates a PTE the MMU already trusts, so
    a single forged entry hands you read/write over arbitrary physical memory — including kernel
    text and `struct cred`. No instruction pointer is hijacked, so DEP/NX, SMEP/SMAP, KASLR, and
    CFI are all irrelevant; the attack is purely *data-only*. The hard part is getting your
    controlled bytes to physically coincide with a live page table, which is solved with a
    cross-cache / page-spray reclaim so a freed object and a freshly allocated PTE page share
    the same physical page.

## Walkthrough

A PTE on x86-64 encodes the PFN in bits 12–51 and flags in the low/high bits:

```text
PTE = 0xe800098952ff43        (example from the Dirty Pagetable writeup)
       |          |  |
       NX/PKey   PFN  flags (_PAGE_PRESENT=bit0, _PAGE_RW=bit1, _PAGE_USER=bit2 ...)
```

Steps (following the Dirty Pagetable construction):

```c
/* 1. Trigger heap bug (UAF / double-free / OOB) on a victim object. */
/* 2. Cross-cache reclaim: free the victim slab so its page returns to the
      page allocator, then spray user page tables so a PT page reuses it.
      "The single sharing page and page table are allocated from the same
       migrate free_cache with the same order." */
/* 3. The freed object now physically overlaps a live PTE array. A write
      primitive through the dangling object becomes a PTE write. */

uint64_t *evil_pte = victim_write_window;   /* aliases real page-table memory */
*evil_pte = (target_phys & PFN_MASK) | _PAGE_PRESENT | _PAGE_RW;   /* forge mapping */
```

Walking the entry into a usable primitive:

```c
/* 4. Point the forged PTE at kernel physical memory, then dereference the
      corresponding userspace virtual address to read/write kernel data. */
char *win = mmap_addr_covered_by(evil_pte);
/* reads/writes now hit target_phys: patch modprobe_path, cred.uid, SELinux state, ... */
```

??? example "Constraints noted in the writeup"
    The PTE's physical-address field is not fully free: the writeup observes that *"bit18 is
    located in the physical address of the PTE, which means that if we don't bypass the
    limitation, we can only patch the kernel where the bit18 of the physical address is 1."*
    Flag bits (e.g. via `sigdelsetmask()` interactions on bit 8 / bit 18) constrain which
    physical targets are reachable without an extra bypass, so target selection is part of the
    exploit, not a free variable.

A 2024 variant ("Flipping Pages", CVE-2024-1086) extends PTMA one level up the page-table
hierarchy: by double-allocating a **PMD** page and a **PTE** page to the same physical frame, a
write to a userland address (`0x40000000`) edits the PTE word directly. A `fork()` + `munmap()`
flushes the TLB so the forged translation takes effect, then a read of the matching higher-level
address dereferences arbitrary physical memory — used there to locate and overwrite
`modprobe_path`.

!!! warning
    The reclaim step is the fragile part. PTE pages come from the page allocator's order-0 PCP
    lists; the victim slab page must be coerced into the same migrate type and order before the
    spray, or the forged-PTE alias never materializes. Mismatched order/zone simply yields a
    benign page.

## Detection

Anomalous page-table allocation churn (mass PTE/PMD allocation via `mmap`/fault storms) right
after a heap free, and post-exploit signatures such as an overwritten `modprobe_path` or
unexpected mappings of kernel-physical frames into a user address space.

## Mitigation

- **PT-Rand** and related defenses randomize/isolate page-table memory so attacker bytes cannot
  be reliably co-located with a live PTE array.
- Page/slab isolation (e.g. `SLAB_VIRTUAL`, separating slab pages from page-allocator pages)
  breaks the cross-cache reclaim that PTMA depends on.
- `CONFIG_INIT_ON_ALLOC_DEFAULT_ON` zeroes pages on allocation, disrupting some forged-PTE reuse
  paths (and tripping `bad_page()` detection on certain v6.4+ flows).

See also [Dirty Pagetable (data-only page-table attack)](dirty-pagetable-page-table-data-only-attack.md),
[page-level cross-cache attack](page-level-cross-cache-attack.md).

## References

- [Dirty Pagetable (Nicolas Wu / yanglingxi1993)](https://yanglingxi1993.github.io/dirty_pagetable/dirty_pagetable.html)
- [Flipping Pages: An analysis of CVE-2024-1086 and hardened exploitation techniques (pwning.tech)](https://pwning.tech/nftables/)
