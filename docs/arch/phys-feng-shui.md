# Phys Feng Shui

> Deterministically steering the OS physical-memory allocator (the buddy allocator) so a victim page table page lands on a Rowhammer-vulnerable physical location, turning probabilistic flips into a reliable exploit.

## Mechanism

!!! note
    Probabilistic Rowhammer exploitation (page-table spraying) hopes a flip lands on
    a useful page. Phys Feng Shui removes the chance: it manipulates the **buddy
    allocator's deterministic behavior** to control *which physical page* the kernel
    hands out next. The buddy allocator splits and merges power-of-two page blocks
    in a predictable order; by first exhausting and then selectively freeing blocks,
    an attacker can predict and choose the physical page returned by a subsequent
    allocation. The attacker uses this to place a templated, flip-vulnerable page
    adjacent to (and a victim page-table page onto) the exact physical cell whose
    flip direction is known.

Phys Feng Shui was introduced in **Drammer** (van der Veen et al., CCS 2016) to
achieve deterministic Rowhammer privilege escalation on mobile (ARM/Android)
without any special OS features like deduplication. The three building blocks are:
DRAM templating (find the flips), then physical massaging (Phys Feng Shui) to land
a page table on a vulnerable cell, then hammering to flip a PFN bit and gain
control of physical memory.

## Walkthrough

The massaging exploits that the buddy allocator returns physically contiguous /
predictable blocks once memory is groomed:

```text
1. Template DRAM           -> record physical offsets with reproducible flips.
2. Exhaust memory          -> allocate until the buddy allocator's free lists are
                              drained, forcing predictable allocation order.
3. Selective free          -> free a chosen block so the next allocation reuses a
                              known physical page (the "feng shui" placement).
4. Land the victim         -> trigger the kernel to allocate a page-table page into
                              that known, flip-vulnerable physical page.
5. Hammer                  -> flip a PFN bit in the victim PTE -> control physical
                              memory -> root.
```

The grooming primitive in Drammer leans on large physically-contiguous
allocations, conceptually:

```c
// Drain and shape the buddy allocator, then capture a known physical page.
allocate_until_exhausted();        // empties higher-order free lists
free_one_chosen_block();           // next alloc will reuse this physical block
trigger_kernel_pagetable_alloc();  // kernel takes the predicted page
// page table now sits on the templated vulnerable cell -> hammer it
```

## Detection

- Extreme memory exhaustion followed by targeted frees is an unusual allocation
  pattern; coupled with Rowhammer activation bursts and ECC errors it is
  detectable.

## Mitigation

- Domain-aware / guard-row physical allocation (e.g. CATT, GuardION on ARM)
  prevents an attacker page from being made physically adjacent to kernel pages.
- ECC, TRR/PRAC, and increased refresh reduce the flips the placement relies on.

## References

- [Drammer: Deterministic Rowhammer Attacks on Mobile Platforms (CCS 2016, PDF)](https://vvdveen.com/publications/drammer.pdf)
- [Flip Feng Shui: Hammering a Needle in the Software Stack (USENIX 2016)](https://www.usenix.org/conference/usenixsecurity16/technical-sessions/presentation/razavi)
