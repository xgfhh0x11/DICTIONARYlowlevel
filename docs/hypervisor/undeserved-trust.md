# undeSErVed trust (CVE-2021-26311)

> AMD SEV/SEV-ES remote attestation is permutation-agnostic — a malicious hypervisor can rearrange a confidential VM's measured memory blocks without changing the attestation result, enabling code execution inside the protected guest.

## Mechanism

!!! note "Bug class / invariant"
    AMD Secure Encrypted Virtualization (SEV / SEV-ES) is meant to protect a guest VM's memory
    from an **untrusted hypervisor**, with *remote attestation* convincing the guest owner that
    the VM launched with the expected, unmodified memory image. The invariant attestation must
    enforce is that the launch measurement uniquely binds *what* is in memory **and where**.

    The undeSErVed-trust research (Wilke, Wichelmann, Sieck, Eisenbarth) shows the measurement is
    **permutation-agnostic**: it does not bind the *ordering / placement* of measured blocks. A
    malicious hypervisor can therefore remap (reorder) guest memory pages in the guest address
    space and still produce a *valid* attestation, because the set of measured contents is
    unchanged even though their layout is not.

The conceptual root cause is an **integrity gap in attestation**: by repurposing existing,
already-measured content placed at attacker-chosen addresses, the hypervisor can redirect the
guest's control flow (ROP-style) without ever failing attestation — defeating the very boundary
SEV exists to protect.

## Walkthrough

!!! warning "Conceptual only"
    High-level model from the public project page / paper. No working SEV attack is reproduced.

1. **Control the host.** The attacker is (or compromises) the hypervisor — exactly the threat
   model SEV claims to defend against.
2. **Map the measured blocks out of order.** During or after launch, the hypervisor places the
   guest's measured memory blocks at addresses of its choosing; attestation still validates
   because it ignores ordering.
3. **Reuse content as gadgets.** Existing measured bytes, now at attacker-chosen locations, are
   composed to alter the guest's execution flow.
4. **Execute in the guest.** The result is attacker-influenced code execution inside the
   confidential VM, with attestation reporting "as expected."

## Detection

!!! note "Telemetry signals"
    - This is an *architectural* attestation weakness, so guest-side runtime detection is limited;
      the practical signal is **platform/firmware version** rather than a behavioral anomaly.
    - **Attestation policy auditing:** verify that confidential-VM launch flows require SEV-SNP
      (which binds page placement) rather than legacy SEV/SEV-ES.
    - **Inventory:** flag EPYC hosts running confidential workloads on pre-SNP microcode/firmware.

## Mitigation

!!! note "Patch & hardening"
    - **Use SEV-SNP.** AMD's stated resolution (AMD-SB-1004) is that SEV-SNP (Secure Nested
      Paging, 3rd-gen EPYC) addresses the issue by binding page ownership/placement; SEV and
      SEV-ES generations remain affected.
    - **Require SNP attestation** in confidential-computing policies before trusting a guest.
    - **Keep host firmware/PSP current** on confidential-compute platforms.

## References

- [undeSErVed trust — project page (University of Lübeck)](https://uzl-its.github.io/undeserved-trust/)
- [NVD — CVE-2021-26311](https://nvd.nist.gov/vuln/detail/CVE-2021-26311)
- [AMD Security Bulletin AMD-SB-1004 — AMD Secure Encrypted Virtualization](https://www.amd.com/en/resources/product-security/bulletin/amd-sb-1004.html)
