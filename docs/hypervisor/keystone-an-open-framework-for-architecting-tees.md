# Keystone: An Open Framework for Architecting TEEs (PMP-based RISC-V enclave)

> A modular, open-source framework for building customizable trusted execution environments on unmodified RISC-V hardware, using a machine-mode Security Monitor and RISC-V Physical Memory Protection (PMP) to isolate enclaves from a privileged-but-untrusted OS and hypervisor.

## Mechanism

!!! note
    Keystone is a **design/framework**, not a vulnerability. The isolation invariant
    is that a small, formally-reasonable **Security Monitor (SM)** running in RISC-V
    **machine mode (M-mode)** — the most privileged mode, below S-mode (OS/hypervisor)
    and U-mode (user) — owns all memory-isolation decisions. The SM programs **PMP**
    entries (the RISC-V Physical Memory Protection registers) so that an enclave's
    physical memory region is accessible only while that enclave runs, and the host
    OS / other enclaves are denied access to it. Because PMP is checked by hardware on
    every physical access regardless of the executing privilege level, even a fully
    compromised S-mode OS cannot read enclave memory.

The trusted computing base (TCB) is deliberately minimized: the SM, the PMP hardware
mechanism, and a per-enclave runtime (**Eyrie**) that provides syscall shimming, page
management, and memory protection inside the enclave. The host OS, the hypervisor, and
all other system software are **outside** the trust boundary. Keystone advocates that
hardware should expose composable security *primitives* (PMP, cache partitioning) and
that policy be built in software, rather than shipping a single fixed enclave design —
contrast this with fixed-function designs. It requires **no hardware changes**.

The boundary holds because of a separation of concerns: the untrusted OS still does
resource *allocation* (it picks which physical pages back an enclave) but the SM does
resource *protection* (it validates the region and locks it behind PMP before the
enclave runs, and scrubs it on teardown). Allocation without protection authority means
a malicious OS can deny service but cannot read or tamper with enclave contents.

## Walkthrough

High-level design flow, conceptually, from the paper and project documentation:

1. The untrusted host requests enclave creation, supplying a contiguous physical region
   and the enclave's measured contents.
2. The SM validates the region (no overlap with SM memory or other enclaves), records a
   **measurement** (hash of initial enclave memory/layout) for attestation, and programs
   a PMP entry covering the region as enclave-private.
3. On enclave entry, the SM flips PMP so the enclave region is accessible to the enclave
   and the rest of physical memory (including OS pages) is restricted per policy; on exit
   it flips back, denying the host any window into enclave memory.
4. Inside the enclave, the **Eyrie** runtime mediates services: requests that need the
   untrusted host (e.g. I/O) are proxied out through explicitly shared, non-secret buffers.
5. **Attestation**: the SM signs the enclave measurement plus a chain rooted in a
   hardware/SM key, so a remote verifier can confirm which code is running before
   provisioning secrets.

!!! warning
    The host OS schedules and pages enclaves but is untrusted. Any data leaving the
    enclave (shared buffers, syscall arguments) is visible to the host and must be
    treated as exposed; secrets must never transit unencrypted shared memory.

??? example "Conceptual responsibility split"
    Allocation = untrusted OS (chooses pages, schedules). Protection = SM (validates,
    PMP-locks, measures, scrubs on free). The OS can stop an enclave but cannot peek
    inside it.

## Detection

Detecting misuse or attacks *against* a Keystone-style deployment (defensive monitoring):

- **Attestation failures / unexpected measurements** at the remote verifier indicate a
  modified enclave binary, a downgraded SM, or a forged report — the primary tripwire.
- **Anomalous SBI/SM calls** from the host: floods of enclave create/destroy, or attempts
  to register regions overlapping SM or peer-enclave memory, suggest probing or a hostile OS.
- **PMP-violation traps** raised to the SM when S-mode code touches enclave-private
  physical pages are direct evidence of an isolation-boundary probe.
- **Side-channel-shaped behavior**: since side channels are out of scope, monitor for
  contention/timing probes (cache, controlled-channel page faults) as residual risk.

## Mitigation

Defenses inherent to the design (and hardening for deployers):

- **Hardware-enforced PMP isolation**: physical-access checks bind even M-mode-adjacent
  software; the SM is the sole PMP authority.
- **Minimal TCB**: keeping SM + Eyrie small shrinks the auditable/attestable surface.
- **Measured boot + remote attestation**: secrets are released only to an enclave whose
  measurement and SM chain verify.
- **Memory scrubbing on enclave teardown** so freed pages returned to the host carry no
  enclave residue.
- **Optional primitives** (cache partitioning, memory encryption modules) to narrow the
  explicitly out-of-scope side-channel and physical-attack surface.
- Threats explicitly **out of scope**: physical attacks and microarchitectural
  side channels — deployers must add orthogonal countermeasures for these.

See also [nested virtualization](nested-virtualization.md) for contrast with VMX/SVM-based
isolation models on x86.

## References

- [Keystone: An Open Framework for Architecting TEEs — arXiv:1907.10119 (EuroSys '20)](https://arxiv.org/abs/1907.10119)
- [Keystone paper PDF (arXiv)](https://arxiv.org/pdf/1907.10119)
- [Keystone Enclave project site](https://keystone-enclave.org/)
- [Keystone Enclave source (GitHub)](https://github.com/keystone-enclave/keystone)
