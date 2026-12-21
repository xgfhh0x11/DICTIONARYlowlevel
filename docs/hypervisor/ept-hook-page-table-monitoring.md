# EPT-hook page-table monitoring (non-writable PTE trap)

> Marking the *guest's own page-table pages* as non-writable in EPT so that every PTE modification traps to the hypervisor — used both to detect EPT hooks and to keep a virtual-address hook valid when the guest remaps the underlying physical page.

## Mechanism

!!! note
    An EPT hook is anchored to a **guest-physical** address, but the thing a defender
    or rootkit actually wants to follow is a **guest-virtual** address (a function, a
    syscall entry). The guest maps GVA→GPA through its *own* page tables, and it may
    repoint that mapping at any time (paging, KVA-shadow, large-page split, copy-on-
    write). To observe those repoints, the hypervisor marks the **GPA of the guest
    PTE page** as read-only (W=0) in the EPT leaf. Because writing a PTE is a *write*
    to that physical page, the guest's update raises an
    [EPT violation](ept-violation-handling.md) (W=0), trapping every page-table edit
    to the host.

The boundary property exploited here is that EPT permissions apply to *whatever* the
host-physical frame is used for — including holding the guest's paging structures.
The guest cannot edit its own page tables without the host noticing, even though,
from the guest's perspective, the page table is ordinary writable kernel memory. The
handler reads the old PTE values, grants the write, single-steps the modifying
instruction via the Monitor Trap Flag, re-reads the page to learn the *new* PTE
values (which GPA the GVA now maps to), then re-revokes write. This is the same
permission-flip/MTF pattern as a code hook, applied to paging-structure pages.

It is dual-use: as **monitoring/detection**, comparing the bytes a guest reads at a
code page against what executes there, or watching for PTEs being flipped to hide a
mapping, exposes [stealth hooks](ept-based-stealth-hooking.md); as **maintenance**,
an EPT-hooking engine uses it to re-resolve its target GVA and move the
execute-only hook to whatever GPA the guest just mapped in.

## Walkthrough

Conceptual flow (public reference: hypervsir's MTF-in-EPT note):

1. Resolve the GPA of the guest page-table page that contains the PTE(s) of interest
   (walk via the guest `CR3`).
2. Set that GPA's EPT leaf to **read-only** (R=1, W=0, X as needed).
3. On a write, an EPT violation fires. The handler:
   - records the *current* PTE values on the page;
   - sets the leaf **writable** (W=1);
   - arms the **MTF** and returns so the guest single-steps the one writing
     instruction;
4. On the MTF VM exit, the handler re-reads the page, diffs old vs. new PTE values to
   see which entry changed and to what GPA, then sets the leaf back to **read-only**.
5. If the changed PTE is one backing a hooked GVA, the engine re-points its
   execute-only hook at the new GPA; if it is a defender, it logs/flags the remap.

```text
EPT[ptpage] = R=1 W=0          ; guest PTE page made read-only
guest writes PTE -> EPT violation (W=0)
  handler: snapshot PTEs; EPT[ptpage] = W=1; set MTF; resume
guest single-steps the write
  MTF vmexit: read PTEs; diff -> learn new GVA->GPA; EPT[ptpage] = W=0
```

!!! warning
    This is acknowledged in the source material as **largely experimental** for full
    page-table coverage: guest page tables have multiple levels, PTE writes are very
    frequent, and EPT granularity is 4 KB, so trapping every PTE write imposes a huge
    performance penalty. It is practical mainly for *infrequently written* structures
    (a specific table page, a rarely-touched data page) rather than blanket coverage.

## Detection

- **Timing:** every PTE write to a monitored table page now costs an EPT violation +
  MTF round trip. A guest can time bursts of page-table activity (e.g. `mmap`/`munmap`
  storms) and observe anomalous slowdowns on specific table pages.
- **Stealth-hook discovery (the defensive use):** by trapping PTE writes the
  hypervisor can correlate code-read vs. code-exec content and catch the asymmetry
  that an [EPT split](ept-split.md) introduces — making this technique itself a
  *detector* for stealth hooks.
- **Host side:** EPT leaves marked read-only over GPAs that the host knows are guest
  paging structures, plus high EPT-violation rates on those GPAs, are the signal.

## Mitigation

- Keep EPT permission control entirely host-owned and auditable; a compromised host
  component using PTE traps to *follow* a victim mapping should be detectable by the
  abnormal violation rate on paging-structure GPAs.
- Because of the cost, defenders should scope PTE-write monitoring to a small set of
  high-value structures rather than all page tables, and prefer cheaper signals
  (e.g. CR3-load exiting) where they suffice.
- Under nested virtualization, ensure L0 correctly shadows write-protection of L1
  guest paging structures so that L1's monitoring cannot be silently subverted by L2.

## References

- [SIMPLE IS BETTER: Monitor Trap Flag (MTF) Usage in EPT-based Guest Physical Memory Monitoring — hypervsir](http://hypervsir.blogspot.com/2014/11/monitor-trap-flag-mtf-usage-in-ept.html)
- [Hypervisor From Scratch – Part 7: Using EPT & Page-Level Monitoring Features (Rayanfam Blog)](https://rayanfam.com/topics/hypervisor-from-scratch-part-7/)
- [Design of !epthook — HyperDbg Documentation](https://docs.hyperdbg.org/design/features/vmm-module/design-of-epthook)
