# VMware XHCI USB out-of-bounds write (CVE-2020-3968)

> An out-of-bounds write in VMware's xHCI (USB 3.0) controller lets a local guest corrupt host `vmware-vmx` memory, causing a DoS or potential hypervisor-level code execution.

## Mechanism

!!! note "Why the boundary breaks"
    The emulated **xHCI (USB 3.0)** controller runs inside the host
    `vmware-vmx` process. The guest supplies transfer descriptors (TRBs),
    context structures, and the length/offset fields that the host uses when it
    copies data into its own heap buffers. The flaw (CWE-787, out-of-bounds
    write): a guest-controlled length/offset is insufficiently validated, so the
    host **writes past a buffer** with guest-influenced data. The crossed
    invariant is the same emulated-device rule as the paired read bug:
    *guest-supplied lengths/offsets must be range-checked before they index host
    buffers.* Because corruption lands in the host process, it is at minimum a
    crash and at worst a control-flow hijack. VMware: the products "contain an
    out-of-bounds write vulnerability in the USB 3.0 controller (xHCI)"; a
    malicious local admin in a VM "may be able to ... crash the VM's vmx process
    or corrupt hypervisor's memory heap."

## Walkthrough

Conceptual reconstruction from VMSA-2020-0015 / NVD. Logic only; not weaponized.

!!! warning "Patched / historical"
    Disclosed and fixed in 2020 (VMSA-2020-0015). Provided for detection and
    understanding, not reproduction on supported builds.

1. A local administrator in the guest programs the emulated xHCI controller's
   transfer rings with a request whose length/offset exceeds the target host
   heap buffer and is **not validated** by the device model.

2. The host's xHCI write path copies guest-influenced bytes **past the
   allocation**, corrupting adjacent host heap objects/metadata.

3. Outcome: `vmware-vmx` crash (DoS) or, with heap grooming and a paired
   infoleak (e.g. CVE-2020-3965), potential hypervisor-level code execution.

## Detection

- **Host-side:** `vmware-vmx` crash during guest USB activity; heap-guard pages
  or allocator integrity checks flag the OOB write in the xHCI/USB path. Crashes
  in `vmware.log` correlated with guest xHCI/USB 3.0 programming are the key
  signal.
- **Behavioral:** A guest issuing xHCI TRBs/contexts with oversized or malformed
  length/offset fields is anomalous.
- **Chaining signal:** An OOB write preceded by an infoleak burst suggests a
  leak-then-corrupt escape attempt rather than a benign fault.

## Mitigation

- **Patch:** Apply VMSA-2020-0015. Fixed: **Workstation 15.5.5**,
  **Fusion 11.5.5**, **ESXi 6.5 = ESXi650-202005401-SG**,
  **ESXi 6.7 = ESXi670-202004101-SG**, **ESXi 7.0 = ESXi_7.0.0-1.20.16321839**.
- **Config hardening:** Remove the virtual **USB 3.0 / xHCI** controller from
  guests that do not need USB 3.0, eliminating the vulnerable write path.
- **Defense in depth:** Keep hosts patched and treat guests as untrusted so a
  heap-corruption primitive cannot be chained into a host escape.

## References

- [VMSA-2020-0015 (VMware/Broadcom advisory)](https://vmware.com/security/advisories/VMSA-2020-0015.html)
- [NVD — CVE-2020-3968](https://nvd.nist.gov/vuln/detail/CVE-2020-3968)
