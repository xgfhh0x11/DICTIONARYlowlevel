# TLB Poisoning Attacks on AMD SEV (AMD-SB-1023)

> AMD SEV/SEV-ES delegate Translation Lookaside Buffer flushing to the untrusted hypervisor; by skipping or mistiming those flushes, a malicious host (aided by an unprivileged in-guest process) can leave stale, "poisoned" TLB entries active across address-space switches, breaking the VM's memory integrity and confidentiality.

## Mechanism

!!! warning "Delegating TLB coherency to the untrusted host"
    A correct virtual-memory system must flush stale TLB entries when the
    effective address space changes, so a virtual address always resolves to the
    intended physical page. Under SEV/SEV-ES, the CPU tags guest contexts by
    **ASID**, but the responsibility for **issuing TLB flushes** when contexts
    switch is left to the **hypervisor** — which the SEV threat model treats as
    *untrusted*. That is the broken invariant: a security-critical coherency
    operation is performed by the adversary.

    A malicious hypervisor can deliberately **withhold or mistime the flush** so
    that, after a switch, the CPU keeps using **stale ("poisoned") TLB entries**
    belonging to a different mapping. Combined with an **unprivileged attacker
    process running inside the SEV guest**, this lets a virtual address silently
    resolve to a physical page the victim context did not intend — yielding
    **out-of-context reads/writes of encrypted guest memory**, i.e. loss of
    integrity and confidentiality, without ever breaking the encryption.

## Walkthrough

High-level reconstruction from the ACSAC 2021 paper (Li, Zhang, Lin) and the AMD
advisory AMD-SB-1023; conceptual only.

1. **Set up two contexts.** The attacker arranges victim and attacker-controlled
   mappings inside the guest such that the same virtual address means different
   physical pages depending on context.
2. **Suppress the flush.** On the context switch the malicious hypervisor omits
   the required TLB invalidation, so entries from the previous context survive.
3. **Use the stale entry.** The guest-side attacker process accesses the virtual
   address while the poisoned entry is live, reaching memory it should not be
   able to address.
4. **Cache-squeeze refinement.** The paper describes a **"cache squeeze"**
   technique to control caching/eviction so the poisoned translation is the one
   actually used at the critical moment, raising reliability.
5. **Scope.** Demonstrated against both **SEV** and **SEV-ES**.

??? example "Advisory facts (representative)"
    - AMD bulletin **AMD-SB-1023**: a malicious hypervisor plus an unprivileged
      guest process may control TLB flushing, causing unexpected behavior with
      potential loss of **integrity, confidentiality, and availability**.
    - **Affected:** 1st, 2nd, and 3rd Gen AMD EPYC and AMD EPYC Embedded
      processors (when using SEV/SEV-ES).
    - **Not affected:** VMs running under **SEV-SNP** on 3rd Gen EPYC, where the
      CPU hardware enforces required TLB flushes rather than trusting the
      hypervisor.

## Detection

- **Host adversary limits in-guest detection.** Because the hypervisor itself
  performs (or skips) the flush, a guest cannot reliably observe the omission;
  the paper frames the issue architecturally rather than as something a victim
  VM can monitor.
- **Behavioral anomalies.** Memory contents that change inconsistently with the
  guest's own access pattern, or unexpected aliasing between contexts, are the
  effect a defender could in principle notice — but trustworthy signals require
  the hardware guarantees that only SEV-SNP supplies.
- **Advisory-driven inventory.** Defenders can *detect exposure* (rather than the
  live attack) by checking whether confidential VMs run on affected EPYC
  generations under SEV/SEV-ES instead of SEV-SNP.

## Mitigation

- **Run confidential VMs under SEV-SNP on supporting hardware.** Per AMD-SB-1023,
  SNP makes the **CPU enforce TLB flushes**, removing the hypervisor's ability to
  poison entries — the definitive fix.
- **Apply AMD firmware/microcode updates** referenced by the advisory for the
  affected EPYC generations.
- **Treat SEV/SEV-ES as confidentiality-best-effort.** Like
  [severity-code-injection-attacks-against-encrypted-vms.md](severity-code-injection-attacks-against-encrypted-vms.md)
  and [sevurity.md](sevurity.md), this attack shows pre-SNP SEV cannot withstand
  a fully malicious host; high-assurance workloads should require SNP.

## References

- [AMD-SB-1023 — TLB Poisoning Attacks on AMD Secure Encrypted Virtualization (SEV)](https://www.amd.com/en/resources/product-security/bulletin/amd-sb-1023.html)
- [TLB Poisoning Attacks on AMD SEV (ACSAC '21, PDF)](https://yinqian.org/papers/acsac21.pdf)
- [ACM DL — TLB Poisoning Attacks on AMD Secure Encrypted Virtualization (ACSAC 2021)](https://dl.acm.org/doi/10.1145/3485832.3485876)
