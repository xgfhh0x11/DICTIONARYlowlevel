# FP-Rowhammer

> Fingerprint a device from the unique spatial distribution of its Rowhammer-induced bit flips — a hardware-rooted identifier that survives software/config normalization, demonstrated at ~99.9% accuracy across 98 DRAM modules.

## Mechanism

!!! note "Manufacturing variation makes each DIMM flip differently"
    DRAM cells vary slightly due to process variation, so the *set* of cells that
    flip under Rowhammer — and the *direction* and *probability* of each flip — is
    effectively a physical-unclonable signature of a given module. Two otherwise
    identical machines, with identical OS images and spoofed browser/hardware
    identifiers, still have **different bit-flip maps**. FP-Rowhammer turns that
    map into a stable, high-entropy device fingerprint.

    Because individual flips are **non-deterministic**, the technique hammers the
    same locations many times and builds a *probability distribution* of flips per
    cell, then compares distributions (rather than single observations) to
    identify or re-identify a device. This statistical sampling is what makes the
    fingerprint stable despite per-trial noise.

It is a privacy/tracking application of [Rowhammer](rowhammer.md) and
[memory templating](memory-templating.md): the template *is* the identifier.

## Walkthrough

**1. Enroll a device.** Hammer a fixed set of locations repeatedly and record the
per-cell flip probabilities to form a reference fingerprint.

```text
enroll:
  for trial in 1..N:
      hammer(region); record flips
  fingerprint = per-cell flip probability vector
```

**2. Re-identify later.** Repeat sampling on an unknown device and compare its
distribution to enrolled fingerprints (e.g. by statistical distance).

```text
identify:
  sample distribution D'
  match = argmin_F  distance(D', F_enrolled)
```

??? example "Reported evaluation"
    ```text
    test bed: 98 DRAM modules
    fingerprinting accuracy: 99.91%
    robust across normalized/obfuscated HW+SW configurations
    ```

!!! warning "Tracking primitive, not a memory-corruption exploit"
    FP-Rowhammer does not escalate privilege; its threat is **deanonymization /
    persistent tracking**. It defeats anti-fingerprinting measures that only
    normalize software-visible attributes, because the signal comes from the
    silicon itself.

## Mitigation

- **Refresh-rate increase / TRR / ECC** reduce or correct flips, shrinking the
  available entropy.
- **Deny untrusted code the ability to hammer** (no uncached fast access, no
  `clflush`, sandbox memory) so the fingerprint cannot be sampled.

## References

- Venugopalan et al. *FP-Rowhammer: DRAM-Based Device Fingerprinting.* AsiaCCS 2025 — <https://arxiv.org/abs/2307.00143>
- *FP-Rowhammer* (UC Davis Computer Architecture) — <https://arch.cs.ucdavis.edu/security/2023/06/30/centauri.html>
