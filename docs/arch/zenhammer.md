# ZenHammer

> Reverse-engineer AMD Zen's secret DRAM addressing, then synchronize non-uniform hammering with refresh to land Rowhammer flips on Zen 2/3 (DDR4) and Zen 4 (DDR5).

## Mechanism

!!! note
    Effective hammering requires hitting physically adjacent rows in the same bank, but
    the CPU's mapping from physical address to DRAM (bank/row/rank) is a secret,
    vendor-specific function — and on AMD Zen it had never been reverse-engineered.
    ZenHammer recovers these **DRAM address functions** on Zen using a DRAMA-style
    timing approach (row-conflict latency clustering plus an XOR-function search),
    accounting for an AMD quirk: a **physical offset must be applied before recovery
    because of system address remapping**. With correct addressing it crafts access
    patterns that **synchronize with DRAM refresh to slip past in-DRAM TRR**, and
    schedules flush/fence instructions to raise activation throughput while preserving
    the access order needed to evade those mitigations.

The paper frames three challenges: (1) reverse-engineering the unknown DRAM addressing
functions, (2) synchronizing with refresh commands to evade in-DRAM mitigations, and
(3) achieving sufficient row-activation throughput.

## Walkthrough

From Jattke et al., USENIX Security 2024 (COMSEC, ETH Zurich; github.com/comsec-group/zenhammer).

1. **Recover the DRAM address functions** with DRAMA-style row-conflict timing on
   non-repeating rows, adding the AMD physical-offset correction (the `DARE` tool).
2. With bank/row geometry known, **identify adjacent aggressor rows** around a chosen
   victim.
3. **Build non-uniform hammering patterns** and **synchronize them to the refresh
   window** so TRR-style in-DRAM mitigations don't catch the aggressors.
4. **Tune the instruction schedule** — regular `MOV` loads with `CLFLUSHOPT`, plus
   fences — to maximize activations per refresh interval while preserving aggressor
   order (the ZenHammer fuzzer).
5. **Template flips** and apply standard memory massaging (page-table / key corruption)
   to exploit.

??? example "Reported numbers (from the COMSEC page)"
    - Zen generations: Zen 2 and Zen 3 (DDR4), Zen 4 (DDR5).
    - 10 DDR4 devices tested (three vendors): flips on **7 of 10** on Zen 2,
      **6 of 10** on Zen 3.
    - DDR5: **first-ever public Rowhammer flips on a DDR5 device** (~42k flips on one
      device of ten tested).
    - End-to-end exploits on Zen averaged ~164 s (page table), ~267 s (RSA-2048),
      ~209 s (sudo).

## Detection

In-DRAM mitigations give no software signal, and the attack runs as an unprivileged
process; performance-counter anomaly detection of high activation rates is the practical
(imperfect) observation point.

## Mitigation

ZenHammer shows in-DRAM TRR alone is insufficient on AMD Zen — it is bypassed via
refresh-synchronized non-uniform patterns — and that DDR5's added on-die mitigations are
not a guarantee (flips were still found on a DDR5 device). Robust defenses require
stronger refresh-management/tracking (increased or targeted refresh, ECC plus detection)
or capacity-isolation defenses such as ZebRAM.

## References

- [ZenHammer: Rowhammer Attacks on AMD Zen-based Platforms (project page, COMSEC ETH Zurich)](https://comsec.ethz.ch/research/dram/zenhammer/)
- [ZenHammer (USENIX Security 2024)](https://www.usenix.org/conference/usenixsecurity24/presentation/jattke)
- [ZenHammer code repository (GitHub)](https://github.com/comsec-group/zenhammer)
