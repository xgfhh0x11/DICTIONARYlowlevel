# CATTmew

> Defeating CATT's software-only physical kernel isolation by Rowhammering "double-owned" DMA/mmap kernel buffers to flip bits in adjacent page tables.

## Mechanism

!!! note "Theory / invariant"
    **CATT** ("CAn't Touch This") is a software-only Rowhammer defense based on
    **physical domain isolation**: it partitions physical memory so that each
    partition is owned by exactly one domain (user vs. kernel) and separates
    partitions with at least one unused **guard DRAM row**. The invariant CATT
    relies on is that an aggressor row and a security-critical victim row never
    sit within hammering distance in *different* domains, so a malicious user
    process's bit flips cannot reach kernel objects (e.g. page tables).

    CATTmew breaks that invariant with the observation of **double-owned memory**:
    modern kernels keep buffers that are *simultaneously owned by kernel and user*
    — allocated in the kernel partition (so CATT places them next to kernel
    objects) yet `mmap`ed read/write into an unprivileged process to avoid copies.
    Such a buffer is hammerable from userspace **and** lives in the kernel
    partition, so it can be placed adjacent to a victim **page table** (PTE page).
    Flipping a bit in a PTE remaps a user-controlled virtual page onto an
    arbitrary physical page — including another page table — yielding full
    kernel-level read/write and root. CATT cannot escape the dilemma: moving these
    buffers to the user partition merely exposes drivers and DMA control data
    instead.

## Walkthrough

The PoC targets two double-owned buffer types as **aggressors** and uses page
tables as the **victim**. The exploit needs neither `pagemap` nor near-OOM memory
exhaustion.

??? example "Double-owned aggressor buffers (conceptual)"
    ```
    # Video4Linux2 video buffers (/dev/video0, major 81)
    #   VIDIOC_REQBUFS  -> request memory-mapped buffers
    #   VIDIOC_QUERYBUF -> get offsets
    #   mmap()          -> map into user space
    #   up to 32 buffers x 600 KB ~= 18.75 MB hammerable from userspace

    # SCSI generic buffers (/dev/sg1)
    #   SG_SET_RESERVED_SIZE -> raise reserved buffer (default 32 KB -> 124 KB)
    #   mmap with SG_FLAG_MMAP_IO
    #   256 x 124 KB ~= 31 MB; sg yields the larger attack surface
    ```

The "**memory ambush**" places an aggressor buffer next to a victim PTE row
without exhausting RAM:

1. Force lazy allocation of **PTE pages** by `mmap`ing a tmpfs file and touching
   its pages (each PTE page maps 2 MB).
2. **Drain small buddy blocks** with repeated 4 KB allocations, monitored via the
   world-readable `/proc/buddyinfo` (Phys-Feng-Shui-style "large blocks first"
   needs ~99% of RAM and crashes; ambush uses "small blocks first").
3. Allocate the double-owned buffer into one DRAM row and PTE pages into the
   adjacent row of the same buddy block (row index set by high physical-address
   bits from the reverse-engineered DRAM map — see
   [DRAM bank/row addressing reverse-engineering](dram-bank-row-addressing-reverse-engineering.md)).

Because `pagemap` is unavailable, double-sided hammering is impossible. CATTmew
instead finds same-bank-different-row (DRSB) address pairs via a
**row-buffer-conflict timing channel** (see
[row-buffer-conflict timing](row-buffer-conflict-timing.md)):

```
# keep only address pairs whose access latency >= 360 cycles
# (clflush + mfence + rdtscp); these are DRSB pairs -> efficient
# single-sided hammering. ~4 min vs ~72 h for naive hammering.
```

Privilege escalation after a flip:

1. Mark each mapped tmpfs page with a unique marker; after each hammer round,
   re-scan. A page that no longer returns its marker had its PTE remapped.
2. Confirm the remapped page is itself a **writable PTE page** by editing an entry
   and checking that another mapping changes.
3. Map arbitrary physical pages -> read/write all memory; scan for the process's
   `struct cred` and overwrite `uid` to 0 for root.

!!! warning "Footguns"
    - **No CVE.** CATTmew attacks an academic defense plus the generic Rowhammer
      DRAM bug; it is not a vendor product disclosure.
    - **The PoC is x86-64 / Linux only** (Dell Latitude E6420, Lenovo ThinkPad
      T420, Ubuntu 16.04). ARM/Android and the ION allocator appear only as
      *related-work motivation*, not as implemented targets.
    - TLB cannot be flushed unprivileged: CATTmew `clflush`es the changed PTE to
      memory and bounces the process across two cores to force a context-switch
      TLB flush.

## Detection

ANVIL-style performance-counter detection can be evaded with **one-location
hammering** and by hiding the exploit inside an **SGX enclave** (perf counters do
not record enclave cache activity). Restricting `/proc/buddyinfo` and `pagemap`
only mildly inconveniences the attack.

## Mitigation

- The authors' own stopgap: apply CATT's guard-row idea **to the driver buffers
  themselves** — allocate each video/sg buffer from contiguous pages with one
  guard row on each side (~16 KB waste per buffer). Does not scale to all 500+
  mmap'd kernel buffers.
- Hardware: targeted/increased DRAM refresh and TRR (note: TRR was later shown
  bypassable, e.g. [TRRespass](trrespass.md)). SECDED ECC corrects only single-bit
  flips and is insufficient against multi-bit flips.
- Eliminating the root cause requires the standard Rowhammer family defenses; see
  [Rowhammer](rowhammer.md) and [double-sided Rowhammer](double-sided-rowhammer.md).

## References

- [CATTmew: Defeating Software-only Physical Kernel Isolation (arXiv:1802.07060)](https://arxiv.org/abs/1802.07060)
- [CATTmew full PDF](https://arxiv.org/pdf/1802.07060)
