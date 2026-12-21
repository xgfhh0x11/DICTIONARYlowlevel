# Hardware-Backed Heist: Extracting ECDSA Keys from Qualcomm's TrustZone

> A cache and branch-predictor side channel against Qualcomm's QSEE/Keymaster leaks ECDSA nonce bits during signing, allowing full recovery of a 256-bit private key from the hardware-backed keystore.

## Mechanism

!!! note "Bug class: a TEE shares microarchitectural state with the untrusted world, and uses a non-constant-time ECDSA"
    Android's *hardware-backed keystore* stores private keys inside the TrustZone secure world (Qualcomm's QSEE) so that even a rooted Android (normal world) kernel cannot read them. The security boundary is the normal-world / secure-world split enforced by TrustZone.

    Two facts combine to break it:

    1. **Shared microarchitecture.** TrustZone does not partition the L1 data cache or the branch target buffer (BTB). The normal world and the secure world contend on the *same* cache sets and predictor entries, so secure-world memory-access and branch patterns become observable from the normal world.
    2. **Secret-dependent control flow.** The ECDSA signing routine's scalar multiplication processes the per-signature **nonce `k`** with code paths and table lookups that depend on `k`'s bits. Observing those access patterns leaks **a few most/least-significant bits of each nonce**.

    Leaking even a handful of nonce bits per signature turns ECDSA key recovery into the **Hidden Number Problem (HNP)**: a lattice reduction over many partially-known nonces recovers the long-term private key. The violated invariant is "secret-dependent operations must be constant-time and isolated"; neither held.

## Walkthrough

??? example "High-level recovery flow (conceptual)"
    1. **Spy from the normal world.** Run an unprivileged monitor that performs high-resolution **Prime+Probe on the L1D cache** and simultaneously probes the **BTB**, achieving high temporal and spatial precision with low noise (the public *Cachegrab* tooling demonstrates this on Cortex-A cores).
    2. **Trigger signing.** Repeatedly ask the keystore (Keymaster) to produce ECDSA P-256 signatures over chosen messages while sampling the spy traces.
    3. **Extract nonce bits.** Correlate the per-trace cache/branch activity with the scalar-multiplication structure to infer a small number of bits of each nonce `k`.
    4. **Solve HNP.** Given many `(signature, partial nonce)` pairs, build inequalities and run repeated **lattice (LLL/BKZ) reductions** over random subsamples; the correct 256-bit private key falls out after a few attempts (on the order of minutes).

    Demonstrated on a Nexus 5X (Snapdragon 808, Cortex-A57/A53). Tracked as **CVE-2018-11976**.

## Detection

- **On-device anomaly:** an unprivileged process performing tight, repetitive cache-eviction / timing loops (Prime+Probe pattern) while a Keymaster signing service is exercised at high frequency.
- **Telemetry:** abnormal volume of keystore signing requests from a single app; sustained 100% CPU on a core pinned alongside the TEE.
- **EDR/heuristic:** native code measuring per-access latency via cycle counters and mapping shared cache sets — uncommon in benign mobile apps.
- The leak itself is timing-only; detection focuses on the spying workload and abnormal keystore call rates.

## Mitigation

!!! warning "Fixed by Qualcomm in the April 2019 Android security update"
    Reported to Qualcomm in 2018; customers notified Oct 1, 2018; patch shipped in the **April 2019** Android security bulletin under **CVE-2018-11976**.

- **Constant-time / blinded ECDSA:** make scalar multiplication data-oblivious and add **nonce/scalar blinding** so observed access patterns no longer correlate with `k`. This was Qualcomm's fix direction.
- **Reduce microarchitectural sharing:** flush/partition shared cache and predictor state across the secure/normal world boundary on world switches.
- **Defense in depth:** rate-limit keystore signing, and prefer key-use policies that bound the number of signatures an attacker can collect (HNP needs many samples).

## References

- [NCC Group: Whitepaper – Hardware-Backed Heist (research blog)](https://www.nccgroup.com/research-blog/whitepaper-hardware-backed-heist-extracting-ecdsa-keys-from-qualcomm-s-trustzone/)
- [NCC Group: Hardware-Backed Heist whitepaper (PDF)](https://www.nccgroup.com/media/xw4fmndo/_hardwarebackedheist.pdf)
- [ACM CCS 2019 paper listing](https://dl.acm.org/doi/10.1145/3319535.3354197)
- [Threatpost: Qualcomm Critical Flaw Exposes Private Keys (CVE-2018-11976)](https://threatpost.com/qualcomm-critical-flaw-private-keys-android/144112/)
