# GoFetch: Breaking Constant-Time Crypto with Data Memory-Dependent Prefetchers
> Apple silicon's Data Memory-Dependent Prefetcher dereferences cached values that look like pointers, leaking secret-dependent data and breaking constant-time cryptographic implementations on M1/M2/M3.

## Mechanism

!!! note "Bug class: a prefetcher that violates the constant-time threat model"
    Constant-time (CT) cryptography is built on one invariant: **no secret value ever influences a memory address or a branch**, so execution leaves no secret-dependent footprint in cache/timing channels. Classic prefetchers respect this — they predict based on *access patterns* (strides), not on the *data values* being loaded.

    A **Data Memory-Dependent Prefetcher (DMP)**, present in Apple M-series CPUs, breaks that invariant. The DMP inspects **values already in the cache**, and if a value *looks like a pointer*, it speculatively **dereferences it** and prefetches the pointed-to address into cache. The Apple DMP is unusually aggressive: it activates on behalf of any program and will chase pointer-like data regardless of whether the program ever intended to dereference it.

    This destroys the CT guarantee because now **data values — not just addresses — affect memory traffic**:

    - An attacker arranges that an intermediate secret-dependent value in the victim's CT code happens to equal (or be shaped into) a pointer.
    - If the DMP "decides" that value is a pointer, it dereferences it, pulling a chosen line into cache that the attacker can detect (Prime+Probe / Flush+Reload).
    - Whether the DMP fired thus reveals a property of the secret value. By iterating a **chosen-input** strategy, the attacker peels secret bits one at a time.

    The paper demonstrates key extraction against OpenSSL Diffie-Hellman, Go RSA, and the post-quantum schemes CRYSTALS-Kyber and CRYSTALS-Dilithium — i.e. it defeats both classical and PQC constant-time code. Reported figures include extracting a 2048-bit RSA key in under an hour and a 2048-bit DH key in a couple of hours.

## Walkthrough

??? example "High-level conceptual flow (gofetch.fail, USENIX Security 2024)"
    Conceptual only — no offsets or gadgets:

    1. **Confirm the DMP exists / triggers.** Plant a value in cache and a target buffer; observe (via a cache channel) whether the target line gets prefetched. If it does, the DMP dereferenced the planted value as a pointer.

    2. **Craft chosen inputs.** Feed the victim CT routine inputs such that an intermediate secret-dependent value becomes a *pointer-shaped* value only when a guessed secret bit/limb has a particular value.

       ```text
       craft input so that:  intermediate = f(secret, guess)
       if guess correct  -> intermediate looks like a pointer -> DMP fires
       if guess wrong    -> intermediate not pointer-like      -> DMP silent
       ```

    3. **Read the DMP via cache.** Use Prime+Probe / Flush+Reload to detect whether the DMP performed the extra dereference, revealing whether the guess was correct.

    4. **Iterate.** Repeat across all secret limbs/bits to reconstruct the full key, even though every victim instruction was constant-time.

## Detection

- **Very difficult on-host:** the leak is microarchitectural and the victim runs normal CT code; there is no crash or obvious anomaly.
- **Behavioral heuristics:** a co-resident process performing large numbers of timed cache measurements (Prime+Probe/Flush+Reload loops) adjacent to a crypto workload; sustained eviction-set probing.
- **HPC (where available):** anomalous prefetch / cache-fill activity correlated with crypto operations may be a weak indicator.
- Detection is largely impractical; defense is by mitigation, not monitoring.

## Mitigation

- **Cannot be patched in silicon** on existing M1/M2 — it is a hardware design property. Defense is in cryptographic software.
- **DIT bit / DMP disable:** on some Apple cores the Data-Independent Timing (DIT) control and, on M3, a dedicated DMP-disable mechanism (DIT) can suppress the prefetcher for sensitive code; M1/M2 lack a per-process DMP off switch (some control only on certain cores).
- **Crypto library hardening:** input/ciphertext blinding and masking so that no intermediate secret-dependent value is ever pointer-shaped; avoid placing secret data where the DMP can interpret it as a pointer.
- **Scheduling isolation:** run crypto on cores or contexts not shared with untrusted code where feasible.
- Library maintainers (OpenSSL, Go, PQC reference code) issued guidance/updates to add such countermeasures.

## References

- [GoFetch project site](https://gofetch.fail/)
- [GoFetch paper PDF (USENIX Security 2024)](https://gofetch.fail/files/gofetch.pdf)
- [GoFetch artifact / source — FPSG-UIUC on GitHub](https://github.com/FPSG-UIUC/GoFetch)
