# SMRAM cache-poisoning (CR0.CD attack)

> By reprogramming MTRRs to mark the SMRAM range as write-back cacheable, an
> attacker fills the CPU cache with chosen bytes at SMBASE addresses; the next
> SMI executes the cached (poisoned) lines instead of real SMRAM — code
> execution in SMM.

## Mechanism

!!! note "The cache doesn't honor the chipset's SMRAM protection"
    SMRAM is normally marked **uncacheable**, and the chipset blocks non-SMM
    access to those physical addresses. But the *caching behavior* of a physical
    range is governed by the CPU's Memory Type Range Registers (MTRRs), which
    pre-SMRR were freely writable by ring 0 (on Linux, trivially via
    `/proc/mtrr`). Wojtczuk & Rutkowska (2009) observed the cache does not
    enforce the SMRAM access restriction:

    1. Reprogram an MTRR so the SMRAM/SMBASE physical range is **write-back**
       (cacheable) instead of uncacheable.
    2. Write attacker bytes (e.g. SMI-handler shellcode) to those addresses. The
       chipset discards the writes to actual SMRAM DRAM, but the **cache lines
       are populated** with the attacker data ("poisoned").
    3. Trigger an SMI. The CPU enters SMM and fetches the handler from SMBASE —
       and gets a **cache hit on the poisoned lines**, executing attacker code
       in SMM instead of the genuine handler.

    The broken invariant: *"only SMM can supply the bytes the CPU runs in SMM."*
    Cache state, controlled from ring 0 via MTRRs, becomes the real source of
    SMM instructions. Two PoCs were shown: dumping SMRAM and executing code in
    SMM.

## Walkthrough

Conceptual, defensive (the original PoCs are board-specific):

```text
1. From ring 0, set an MTRR covering the SMRAM range to write-back (WB).
   (Historically: write /proc/mtrr on Linux as root.)
2. Write the desired SMM payload bytes to SMBASE-relative addresses; this
   fills/poisons the cache lines (actual SMRAM DRAM writes are dropped).
3. Generate an SMI (e.g. I/O port 0xB2) before the lines are evicted.
4. SMM entry hits the poisoned cache -> attacker code runs in SMM (ring -2).
```

Expected result on a vulnerable (pre-SMRR) platform: SMRAM dump or SMM code
execution. On SMRR-protected CPUs the attack fails (below).

## Detection

- Largely undetectable from the OS at the time; modern indicators are
  unexpected MTRR changes covering SMRAM and SMRAM integrity-measurement
  mismatches.

## Mitigation

- **SMRR (System Management Range Registers)**: introduced as the direct fix —
  they pin the cacheability/type of the SMM range so it cannot be made cacheable
  outside SMM, and restrict access to SMM. Verify with CHIPSEC's `common.smrr`
  (see [SMRR misconfiguration](smrr-misconfiguration.md)).
- Lock SMRAM (D_LCK) as a complementary control (see
  [SMRAM not locked](smram-not-locked.md)).

## References

- [Attacking SMM Memory via Intel CPU Cache Poisoning — Invisible Things Lab blog](https://blog.invisiblethings.org/2009/03/19/attacking-smm-memory-via-intel-cpu.html)
- [Attacking SMM memory via Intel CPU cache poisoning — Help Net Security](https://www.helpnetsecurity.com/2009/03/19/attacking-smm-memory-via-intel-cpu-cache-poisoning/)
