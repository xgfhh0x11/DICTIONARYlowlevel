# VMware Workstation/Fusion OOB read (CVE-2024-22251)

> A guest-triggerable out-of-bounds read (CWE-125) in the emulated USB CCID (chip card interface device) of VMware Workstation and Fusion: a guest admin drives the virtual smart-card reader so the host backend reads past a buffer, disclosing host `vmware-vmx` process memory to the guest. Fixed in VMSA-2024-0005 (Workstation 17.5.1 / Fusion 13.5.1).

## Mechanism

!!! note
    USB CCID is the USB Chip/Smart Card Interface Device class; VMware emulates a
    CCID reader so a guest can use host smart cards. The emulation lives in the
    host `vmware-vmx` (VMX) process and parses CCID protocol messages whose
    length/offset fields are supplied by the guest driver. The isolation
    invariant is that the host must validate every guest-supplied length/index
    against the actual size of the backing buffer *before* reading from it.

    CVE-2024-22251 is an **out-of-bounds read (CWE-125)**. A guest-controlled
    length or offset in a CCID request is used to index/copy from a host buffer
    without sufficient bounds checking, so the backend reads beyond the intended
    region and returns those extra bytes toward the guest. The boundary crossed
    is **host → guest information disclosure** (no integrity/availability impact):
    VMware rated it Moderate, CVSSv3 5.9, triggerable only by an actor with local
    administrative privileges inside the VM. Leaked host memory (potential
    pointers) can serve as an ASLR-defeating primitive feeding a separate
    corruption bug.

This is the read-side analogue of the descriptor-length trust failures seen in
[VMware UHCI USB controller bug](vmware-uhci-usb-controller-bug.md) — same
"trust the guest-supplied length" device-backend class, but a disclosure rather
than a write.

## Walkthrough

Public, patched issue (VMSA-2024-0005). Conceptual path only:

1. Inside a guest with a virtual USB controller and the CCID/smart-card device
   reachable, obtain local administrator (driver-level control of the device).
2. Build a CCID protocol message whose declared length/offset exceeds the bytes
   actually backing the host buffer for that request.
3. The host CCID emulation reads using the oversized length and copies bytes from
   beyond the buffer back toward the guest as part of the response.
4. The guest reads the response and recovers residual host `vmware-vmx` memory;
   repeat to accumulate leaked data (e.g. host pointers).

!!! warning
    Historical/patched, conceptual only. This is an OOB *read* (disclosure), not
    a write/escape. No offsets or struct layout provided.

## Detection

- Host: this is a silent read; detection is behavioral — a guest issuing CCID
  requests with anomalous/oversized length fields, or repeatedly re-driving the
  smart-card reader. A robust backend may also abort: watch for `vmware-vmx`
  errors tied to that VM's USB/CCID activity.
- `vmware.log` for the VM: CCID/USB device-error or reset entries.
- Inventory: enumerate VMs with a virtual USB controller and smart-card / CCID
  passthrough enabled to scope exposure.

## Mitigation

- Apply VMSA-2024-0005 fixes: VMware Workstation 17.5.1 and Fusion 13.5.1. No
  workaround other than patching.
- Hardening: remove the virtual USB controller / disable smart-card (CCID)
  passthrough on VMs that do not need it, eliminating the reachable device.
- Compiler/OS defense-in-depth: rigorous bounds validation on all guest-supplied
  lengths; ASan/fuzzing of device parsers; sandbox and least-privilege the device
  emulation so a leak yields minimal value.

## References

- [VMSA-2024-0005 (Broadcom/VMware advisory)](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/24265)
- [Rapid7: VMSA-2024-0005 / CVE-2024-22251 (Fusion)](https://www.rapid7.com/db/vulnerabilities/vmsa-2024-0005-cve-2024-22251-fusion/)
