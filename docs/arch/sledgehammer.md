# SledgeHammer

> Amplifying Rowhammer by hammering many DRAM banks in parallel, which both parallelizes activations and prevents the memory subsystem from reordering repeated same-address reads.

## Mechanism

!!! note
    DRAM banks are independent and accesses to different banks are serviced in
    parallel, while single-bank hammering serializes accesses and wastes
    bandwidth. SledgeHammer interleaves hammering across many banks at once. The
    deeper root cause it identifies is that interleaving reads across banks
    **prevents the memory subsystem from reordering** repeated reads to the same
    address, keeping ACT-to-ACT latency low while activating many rows. This
    requires the non-serializing `clflushopt` (available on DDR4-era Intel); plain
    `clflush` serializes and removes the benefit, which is why DDR3 sees no gain.

The benefit peaks at a small number of banks (often around 2–4) and then declines
as aggregate ACT-to-ACT time rises again with more banks.

## Walkthrough

The hammer loop reads aggressors spread across multiple banks, flushing with
`clflushopt` so the flushes do not serialize:

```c
// aggressors[b][i] : aggressor rows in bank b
for (;;) {
    for (int b = 0; b < NBANKS; b++)
        for (int i = 0; i < NAGG; i++)
            *(volatile char *)aggressors[b][i];   // read across banks
    for (int b = 0; b < NBANKS; b++)
        for (int i = 0; i < NAGG; i++)
            clflushopt(aggressors[b][i]);          // non-serializing flush
    mfence();
}
```

??? example "Reported results"
    - Up to ~7x more "flippyness" (≈7.32x average; up to 13.1x on i7-6700),
      peaking when moving from 1 to 2 banks.
    - DDR4: banks swept 1->6, ~5.8x increase in raw flips peaking around 4 banks
      with 10-sided hammering; patterns 3-/10-/19-sided.
    - First reported flips on Intel 12th-gen Alder Lake (i7-12700K), where
      single-bank hammering produced zero; best pattern ~8K bits/hour.
    - Browser (Chrome & Firefox, no THP): self-evicting multi-bank pattern plus
      timing-based contiguous-physical-address detection; first flip in ~20 s on
      average; up to ~169 bits/hour; demonstrated a 64-bit write primitive in
      Firefox.

## Mitigation

Controller-level refresh management that bounds disturbance regardless of access
parallelism is the durable fix. Note that bank-parallel hammering can defeat
defenses that profile only single-bank activation rates.

## References

- [SledgeHammer: Amplifying Rowhammer via Bank-level Parallelism (USENIX Security 2024, NSF PAR full text)](https://par.nsf.gov/servlets/purl/10532322)
- [SledgeHammer (USENIX presentation page)](https://www.usenix.org/conference/usenixsecurity24/presentation/kang)
