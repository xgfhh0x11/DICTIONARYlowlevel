# Data Memory-Dependent Prefetcher leak (Augury)

> Augury shows Apple Silicon's Data Memory-Dependent Prefetcher (DMP) dereferences pointer-shaped values it finds in memory and prefetches their targets, leaking "data at rest" that the core never architecturally read.

## Mechanism

!!! note "Theory / invariant"
    A **Data Memory-Dependent Prefetcher (DMP)** inspects the *contents* of memory
    to decide what to prefetch, rather than only the *addresses* of prior
    accesses. When it sees a value that "looks like" a pointer, it dereferences
    that value and prefetches the pointed-to line into cache.

    This is fundamentally different from a **stride / IP prefetcher** (see
    [stride IP prefetcher leakage](stride-ip-prefetcher-leakage.md)), which only
    observes the address stream and never reads the data being loaded. A stride
    prefetcher cannot follow irregular pointer-chasing; a DMP is built for it.

    Augury reverse-engineered an **Array-of-Pointers (AoP)** DMP on Apple Silicon.
    The crucial invariant it breaks: the DMP chases pointers the program **never
    architecturally dereferenced** — not even speculatively. The mere fact that a
    pointer's *target* landed in cache reveals that the pointer value existed in
    the array. This is **"data at rest"** leakage; as the project states,
    "speculative execution could be completely disabled and Augury would still
    work," distinguishing it from Spectre/MDS-class transient-execution attacks.

## Walkthrough

??? example "Array-of-Pointers trigger and side-channel readout (conceptual)"
    ```c
    // 1. Setup: build an array of pointers; access entries in order to
    //    train the AoP DMP to "run ahead".
    for (i = 0; i < len(arr); i++) {
        *arr[i];          // dereference each pointer
    }
    // After a few in-order dereferences the DMP starts prefetching FURTHER
    // entries of arr AND dereferencing those pointer values itself,
    // pulling their targets into cache — even past the bound the program
    // actually accessed.

    // 2. Readout: probe each candidate TARGET address with a cache timing
    //    side channel (Flush+Reload / Prime+Probe on the targets, not the
    //    pointers):
    //      fast access (~L2 latency) -> DMP prefetched it -> pointer was present
    //      slow access (cache miss)  -> it was not
    ```

The repo characterizes a **"minimal AoP"** — the smallest pointer-array
arrangement and access sequence that reliably activates the DMP (kept conceptual
here; exact element counts/offsets are not reproduced).

- **Affected:** Apple **A14, M1, M1 Max** confirmed; older A-series and M1 Pro
  suspected. Tested Intel and AMD parts showed **no evidence** of this DMP.
- **Limitation:** Augury only leaks **pointers / data at rest** — the existence
  and value of pointer-shaped data. It is **not** a general read primitive.

!!! warning "Footguns / scope"
    - Defenses that work by tracking the *core's* data accesses (Speculative Load
      Hardening, transient-execution mitigations) **do not help**, because the
      leaked data is never read by the core.
    - **GoFetch (USENIX Security 2024)** later showed the M-series DMP is far more
      aggressive: it activates whenever a loaded value merely *looks like* a
      pointer, with no strict AoP training pattern. That breaks **constant-time
      cryptography** — the DMP dereferences secret-derived pointer-like values,
      generating secret-dependent memory accesses. GoFetch extracted keys from
      OpenSSL Diffie-Hellman, Go RSA, and CRYSTALS-Kyber / Dilithium on M1/M2/M3.

## Detection

The leak produces no architectural read of the leaked pointer, so software-side
read tracking cannot see it. Practical detection relies on observing the DMP's
prefetch footprint via the same cache timing channels used to mount the attack
(see [Flush+Reload](../sidechannel/flush-reload.md),
[Prime+Probe](../sidechannel/prime-probe.md)).

## Mitigation

- **Apple DIT (Data Independent Timing) bit:** disables the DMP on **M3**, but
  **not** on M1/M2.
- **Intel DOIT (Data Operand Independent Timing) bit:** disables the analogous
  DMP on Raptor Lake.
- An HID configuration bit (`SYS_APL_HID11_EL1[30]`) can disable DMPs on M1/M2 but
  needs kernel support not exposed in stock macOS.
- **Cryptographic blinding** and per-implementation constant-time hardening work
  but carry significant, sometimes DMP-bespoke, performance cost.

## References

- [Augury: Using Data Memory-Dependent Prefetchers to Leak Data at Rest (publication page, S&P 2022)](https://jose-sv.github.io/publication/augury)
- [Augury official site (prefetchers.info)](https://www.prefetchers.info/)
- [Augury artifact (GitHub: FPSG-UIUC/augury)](https://github.com/FPSG-UIUC/augury)
- [GoFetch: Breaking Constant-Time Cryptographic Implementations Using DMPs (USENIX Security 2024)](https://gofetch.fail/)
