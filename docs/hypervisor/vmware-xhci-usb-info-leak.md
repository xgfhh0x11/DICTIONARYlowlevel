# VMware XHCI USB info leak (CVE-2020-3965)

> An information leak in VMware's xHCI USB controller lets a local guest read privileged hypervisor memory from the host `vmware-vmx` process via an out-of-bounds read.

## Mechanism

!!! note "Why the boundary breaks"
    VMware emulates the **xHCI (USB 3.0)** host controller inside the
    `vmware-vmx` process. The guest drives it by placing transfer descriptors
    (TRBs) and context structures in shared/guest physical memory, supplying
    length and offset fields that the host uses to index its own buffers. The
    flaw (CWE-125, out-of-bounds read): a guest-controlled length/offset is not
    fully range-checked, so the host **reads past the intended buffer** and may
    return those bytes to the guest. The crossed invariant is the universal
    emulated-device rule: *guest-supplied lengths and offsets must be validated
    before they index host memory.* The disclosed bytes are privileged host
    memory, so this is an ASLR/secret-leaking primitive rather than a crash.
    VMware: the products "contain an information leak in the XHCI USB
    controller" allowing a local actor "to read privileged information."

## Walkthrough

Conceptual reconstruction from VMSA-2020-0015 / NVD. Logic only; not weaponized.

!!! warning "Patched / historical"
    Disclosed and fixed in 2020 (VMSA-2020-0015). Shown for detection and
    understanding, not reproduction on supported builds.

1. A local actor in the guest programs the emulated xHCI controller's transfer
   rings / context structures with a request whose length or offset field
   exceeds the host buffer it indexes.

2. The host's xHCI read path uses that field **without a full bounds check** and
   reads adjacent host memory.

3. Those out-of-bounds bytes — privileged `vmware-vmx` memory — are returned to
   guest-visible memory, disclosing host secrets/pointers.

## Detection

- **Host-side:** An infoleak is silent (no crash). ASan/valgrind-style tooling
  flags the OOB read in the xHCI path; on production hosts, correlate
  `vmware.log` xHCI/USB activity with anomalous guest request patterns.
- **Behavioral:** A guest emitting xHCI TRBs/contexts with oversized or
  malformed length/offset fields is anomalous for normal USB use.
- **Chaining signal:** A leak often precedes a write attempt — watch for a
  later `vmware-vmx` crash (cf. the paired CVE-2020-3968 OOB write).

## Mitigation

- **Patch:** Apply VMSA-2020-0015. Fixed: **Workstation 15.5.2**,
  **Fusion 11.5.2**, **ESXi 6.5 = ESXi650-202005401-SG**,
  **ESXi 6.7 = ESXi670-202006401-SG**, **ESXi 7.0 = ESXi_7.0.0-1.20.16321839**.
- **Config hardening:** Remove the virtual **USB 3.0 / xHCI** controller from
  guests that do not need USB 3.0, removing the vulnerable read path.
- **Defense in depth:** Keep hosts patched so this leak cannot supply the
  address disclosure needed to weaponize a host-memory-corruption bug.

## References

- [VMSA-2020-0015 (VMware/Broadcom advisory)](https://vmware.com/security/advisories/VMSA-2020-0015.html)
- [NVD — CVE-2020-3965](https://nvd.nist.gov/vuln/detail/CVE-2020-3965)
