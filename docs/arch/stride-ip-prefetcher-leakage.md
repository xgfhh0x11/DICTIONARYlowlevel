# Stride/IP Prefetcher Leakage (AfterImage)

> Mistrain the per-IP stride prefetcher's shared history table to leak a victim's control flow and track its load operations.

## Mechanism

!!! note
    Intel's **IP-stride prefetcher** keeps a small per-load history table indexed by
    the load instruction's pointer (IP). Each entry stores the last address seen,
    the observed stride, and a small confidence counter; once a load repeatedly
    walks memory at a constant stride the confidence saturates and the prefetcher
    begins fetching ahead. AfterImage observes that this table is **shared across
    security boundaries** and — on the reverse-engineered Haswell/Coffee Lake parts —
    is indexed only by the **low 8 bits of the IP with no full-IP tag**, so an
    attacker load and a victim load can *collide* in the same entry. The attacker
    mistrains an entry to a known stride, lets the victim run, then checks whether
    the prefetcher state changed (whether a prefetch fired) to infer which
    secret-dependent load or branch executed. Unlike Spectre or Flush+Reload alone,
    the transmission needs **neither speculation nor a cache primitive** — the
    prefetcher state itself is the covert medium (AfterImage-PSC).

The reverse-engineered Haswell/Coffee Lake structure: **24 entries**, **FIFO**
replacement, a **2-bit confidence** field (threshold 2), and a **13-bit stride**
field (1 sign bit + 12 magnitude bits, so |stride| < 2 KiB). Strides are trained
in cache-line units, e.g. "stride 7" = 7 x 64 B.

## Walkthrough

The paper (Chen, Pei, Carlson, ASPLOS 2023) describes three variants and a covert
channel. Conceptual flow:

1. **Know the prefetcher.** Index = low 8 bits of the IP; 24 FIFO entries;
   confidence threshold 2 (needs >2 training iterations to start prefetching).
2. **Train.** Execute a strided address sequence on an attacker IP that maps to the
   same 8-bit-indexed entry as the victim's target load, saturating confidence for a
   chosen stride.
3. **Flush** (cache-measurement variants) the lines a fired prefetch would touch.
4. **Trigger.** Let the victim run; a secret-dependent load updates the shared entry.
5. **Probe.** Either Prime+Probe / Flush+Reload on the would-be prefetch target, or
   read prefetcher state directly (AfterImage-PSC).

??? example "Reported results (from the paper)"
    - Variant 1 (cross-thread control-flow leak): **99%**; cross-process **97%**.
    - Variant 2 (cross user-kernel boundary): **91%** over 200 rounds.
    - Covert channel: **833 bps**, error rate **< 6%**.
    - End-to-end attack on a timing-constant RSA (1024-bit exponent): full key in
      **188 min** (~10 s/bit, ~5 iterations/bit), per-bit success **82%** via PSC.
    - Platforms: Intel i7-4770 (Haswell), i7-9700 (Coffee Lake, SGX), Ubuntu 18.04.

A public PoC artifact is referenced by the paper at Zenodo (DOI 10.5281/zenodo.7218907).

## Detection

The channel leaves little software trace; it is observable mainly through
microarchitectural anomaly monitoring. The prefetcher-status variant avoids cache
eviction entirely, so cache-miss-rate detectors miss it.

## Mitigation

The authors propose flushing all **24** prefetcher entries on every context switch
(~1 cycle each), measured at **0.7%** slowdown on the most prefetch-sensitive SPEC
CPU2006/2017 workloads. Other options: tag the history table with a context ID
(e.g. PID) to stop cross-domain sharing, disable the IP-stride prefetcher
(high cost), or avoid secret-dependent branches.

## References

- [AfterImage: Leaking Control Flow Data and Tracking Load Operations via the Hardware Prefetcher (ASPLOS 2023, author PDF)](https://www.comp.nus.edu.sg/~tcarlson/pdfs/chen2023lcfivthp.pdf)
- [ACM DL entry (doi:10.1145/3575693.3575719)](https://dl.acm.org/doi/10.1145/3575693.3575719)
