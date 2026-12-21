# Page-table spraying for Rowhammer

> Filling memory with page-table pages so that a Rowhammer bit flip in a page frame number (PFN) redirects an attacker-owned virtual page onto another page table, yielding control of physical memory.

## Mechanism

!!! note
    A page-table entry (PTE) encodes a page frame number — the physical page a
    virtual address maps to. If Rowhammer flips a bit in a PFN inside a PTE, the
    virtual page now points to a *different* physical page. The decisive trick:
    spray the system with so many page-table pages that, with high probability, the
    new (flipped) PFN happens to land on *another page-table page*. The attacker
    then controls a virtual mapping whose backing page is itself a page table,
    giving the ability to install arbitrary PTEs — i.e. map any physical page
    writable — and escalate to kernel-level memory access.

This is the original Rowhammer privilege-escalation primitive from Seaborn and
Dullien (Project Zero, "Exploiting the DRAM rowhammer bug to gain kernel
privileges"). Because the attacker cannot choose which physical page the corrupted
PFN points to, the technique is *probabilistic*: it fills as much memory as
possible with page tables so the odds that a flip targets one are high. Later work
(Flip Feng Shui, deduplication) made the placement deterministic, but page-table
spraying is the foundational form.

## Walkthrough

The exploit composition:

```text
1. Template DRAM         -> find a reproducible PFN-bit flip in a PTE position.
2. Spray page tables     -> mmap a huge number of pages and fault them in so the
                            kernel allocates many page-table pages filling RAM.
3. Position              -> get a victim PTE onto the templated vulnerable cell.
4. Hammer                -> flip a PFN bit; the mapping now points to a sprayed
                            page-table page.
5. Abuse                 -> write that page (now reachable read/write) to forge
                            PTEs mapping arbitrary physical memory -> kernel R/W.
```

Spraying page tables is done by forcing the kernel to allocate them — large sparse
mappings that are then touched:

```c
// Allocate many pages across many mappings; touching each faults in PTE pages,
// covering physical memory with page-table pages.
for (int i = 0; i < N_MAPPINGS; i++) {
    char *m = mmap(NULL, MAP_SPAN, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    for (size_t off = 0; off < MAP_SPAN; off += 4096)
        m[off] = 0;            // fault in -> kernel allocates page-table pages
}
// then hammer the templated aggressor rows around a victim PTE
```

A flip that lands on a sprayed page table turns one corrupted mapping into the
ability to rewrite PTEs, and from there into arbitrary physical read/write.

## Detection

- The combination of massive memory pressure (page-table spraying) plus
  Rowhammer-style activation bursts is anomalous; DRAM ECC errors and high
  page-table allocation counts are signals.

## Mitigation

- Keep page tables out of attacker-hammerable DRAM (guard rows, domain-aware
  allocation such as that proposed by CTA/CATT-style schemes).
- ECC, TRR/PRAC, and refresh-rate increases reduce or eliminate the flips.

## References

- [Exploiting the DRAM rowhammer bug to gain kernel privileges (Seaborn & Dullien, Project Zero)](https://googleprojectzero.blogspot.com/2015/03/exploiting-dram-rowhammer-bug-to-gain.html)
- [Flip Feng Shui: Hammering a Needle in the Software Stack (USENIX 2016)](https://www.usenix.org/conference/usenixsecurity16/technical-sessions/presentation/razavi)
- [SoftTRR: Protect Page Tables Against RowHammer Attacks (USENIX ATC 2022)](https://www.usenix.org/system/files/atc22-zhang-zhi.pdf)
