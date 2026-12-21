# SEVerity: Code Injection Attacks against Encrypted VMs (CVE-2020-12967)

> Because AMD SEV/SEV-ES encrypts guest memory but does not *integrity*-protect it — and leaves the nested page tables under the hypervisor's control — a malicious hypervisor can smuggle attacker code into the encrypted VM through legitimate I/O paths and then redirect execution to it, with no code gadgets and no dependence on a specific CPU.

## Mechanism

!!! warning "The missing invariant: confidentiality without integrity is not isolation"
    SEV encrypts a VM's RAM and SEV-ES additionally encrypts the saved register
    state across world switches, with the stated goal that a malicious host
    "neither learns nor modifies" guest data. The unstated, *unmet* invariant is
    **integrity**: SEV(-ES) does not authenticate ciphertext, and the
    **nested/second-level page tables (NPT) remain under hypervisor control**.

    SEVerity chains those two gaps:

    - The hypervisor can place known attacker-chosen ciphertext into specific
      encrypted guest pages by driving **I/O** the guest performs (data the
      guest itself causes to be DMA'd/written into its memory).
    - Because the host owns the NPT, it can **remap and relocate** those
      encrypted pages and steer the guest's instruction pointer to the injected
      code without ever needing to *read* plaintext or find gadgets inside the
      guest.

    The result is arbitrary code execution *inside* the confidential VM, driven
    entirely from outside it. CVE-2020-12967 captures the underlying weakness:
    **unprotected nested page tables in SEV permit such manipulation.** This is
    the canonical demonstration that "encrypt the RAM" is not equivalent to
    "isolate the VM."

## Walkthrough

High-level reconstruction from the 2021 IEEE Security & Privacy Workshops
(WOOT) paper and arXiv:2105.13824; logical steps only, no payloads.

1. **Stage code via I/O.** The attacker (malicious hypervisor) arranges for the
   guest to perform I/O that causes attacker-controlled bytes to be written into
   encrypted guest memory. Unlike pure plaintext-recovery attacks, SEVerity does
   not need to decrypt anything — it just needs known ciphertext to land at a
   known guest physical page.
2. **Locate the landing zone.** Using its control of the NPT and observable
   guest behavior, the hypervisor determines where the injected page sits in
   guest physical memory.
3. **Redirect execution.** The hypervisor manipulates the nested page-table
   mappings so that the guest's control flow reaches the injected, encrypted
   payload — sidestepping the SEV-ES rule that the host cannot directly access
   encrypted memory.
4. **Generality.** The paper reports the technique needs **no in-guest gadgets**
   and is **not tied to a specific CPU revision**, distinguishing it from
   earlier SEV code-execution work.

??? example "Reported result (representative)"
    - Demonstrated against **SEV-ES**-protected VMs.
    - **100% success rate** in the authors' evaluation.
    - Framed by the authors as evidence that **memory-integrity protection is
      obligatory** when encrypting VMs — i.e. SEV/SEV-ES alone is insufficient.

## Detection

- **Anomalous I/O-to-execution coupling.** The injection relies on the host
  steering guest I/O and then redirecting control flow; a confidential-computing
  monitor that records dense, unusual NPT remapping around guest I/O buffers
  shortly before a control-flow change has a plausible signal — though in the
  SEV/SEV-ES model the *host* is the adversary, so such telemetry must come from
  hardware/attestation, not the hypervisor.
- **Attestation gaps.** SEV/SEV-ES launch attestation covers initial VM state
  but not runtime page-table integrity; the attack's existence is itself the
  detection insight — the absence of runtime integrity is observable only as
  successful tampering.
- **Guest-side integrity checks** (e.g. self-measurement of critical code pages)
  can surface unexpected modification of executable regions.

## Mitigation

- **Use SEV-SNP.** AMD's **Secure Nested Paging** adds the missing
  integrity/anti-remap protections (reverse-map table, page-validation) that
  prevent the host from silently injecting or relocating guest pages — the
  architectural fix for the CVE-2020-12967 class. Related host-side bugs are
  tracked under SNP hardening (systematic ciphertext side-channels on SEV-SNP).
- **Treat confidentiality-only encryption as insufficient.** The paper's core
  guidance: memory encryption **must** be paired with integrity; designs lacking
  it (SEV, SEV-ES) should not be relied on against a malicious host. This is the
  same lesson as [sevurity.md](sevurity.md) and
  [tlb-poisoning-attacks-on-amd-sev.md](tlb-poisoning-attacks-on-amd-sev.md).
- **Defense in depth for the host.** Reduce hypervisor trust surface and keep
  KVM/firmware patched, since the host is the injection vector.

## References

- [arXiv:2105.13824 — SEVerity: Code Injection Attacks against Encrypted Virtual Machines](https://arxiv.org/abs/2105.13824)
- [IEEE Xplore — SEVerity (SPW/WOOT 2021)](https://ieeexplore.ieee.org/document/9474318)
- [SEVerity paper PDF (arXiv)](https://arxiv.org/pdf/2105.13824)
