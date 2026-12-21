# CAGE: Complementing Arm CCA with GPU Extensions

> A defensive design that extends Arm CCA's Realm confidentiality/integrity from the CPU to unified-memory GPUs using existing Granule Protection Checks plus a "shadow task" mechanism — no hardware changes.

## Mechanism

!!! note "The gap it closes"
    Arm Confidential Compute Architecture (CCA) isolates a **Realm** (a
    confidential VM) from a privileged adversary — including a compromised
    hypervisor or firmware — using hardware **Granule Protection Checks (GPC)**
    that enforce which physical-memory granules each world may access. But CCA's
    guarantees are **CPU-only**: when a Realm offloads work to a **GPU**, the
    GPU's accesses to unified memory fall outside the Realm's protection, so the
    privileged adversary regains a path to confidential GPU data. The "bug class"
    here is therefore an *isolation gap*: the trusted-memory invariant that holds
    for CPU accesses does not extend to the accelerator. CAGE reuses CCA's
    existing GPC primitive to bring GPU accesses under Realm protection, plus a
    novel **shadow task** mechanism to manage confidential GPU applications
    within the Realm model — with no hardware modification.

## Walkthrough

Conceptual design from the NDSS 2024 paper.

1. **Threat model.** A privileged adversary (compromised hypervisor/firmware)
   attempts to read or tamper with a Realm's GPU data in unified memory.

2. **GPC extension.** CAGE applies CCA's Granule Protection Checks to the memory
   the GPU touches, so GPU accesses are validated against the same Realm-vs-world
   policy the CPU already enforces — the adversary can no longer read Realm GPU
   granules.

3. **Shadow task.** A shadow-task mechanism flexibly manages confidential GPU
   applications inside the Realm, mediating submission/scheduling so the
   untrusted host cannot subvert isolation while keeping overhead low.

4. **Result.** Average **2.45% performance overhead** in the authors'
   evaluation, with no hardware changes.

## Detection

- **Policy verification:** Confirm GPC entries cover all memory regions the GPU
  can access for a Realm; gaps (DMA-reachable granules not under GPC) are the
  observable failure mode this design eliminates.
- **Attestation:** As with CCA generally, remote attestation should cover the
  GPU-extension configuration so a relying party can detect a host that has not
  applied the protections.

## Mitigation

- **Adopt the design:** CAGE *is* the mitigation for the CPU-only-isolation gap —
  reuse generic CCA primitives (GPC + shadow tasks) rather than trusting the
  hypervisor/firmware for GPU confidentiality.

## References

- [CAGE: Complementing Arm CCA with GPU Extensions — NDSS Symposium](https://www.ndss-symposium.org/ndss-paper/cage-complementing-arm-cca-with-gpu-extensions/)
- [CAGE paper PDF (NDSS 2024)](https://www.ndss-symposium.org/wp-content/uploads/2024-763-paper.pdf)
