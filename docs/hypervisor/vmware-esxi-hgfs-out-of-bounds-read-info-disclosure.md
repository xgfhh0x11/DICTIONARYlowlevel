# VMware ESXi HGFS out-of-bounds read info disclosure (CVE-2025-22226)

> An out-of-bounds read in the Host-Guest File System (HGFS) implementation lets a guest with VM admin privileges leak host `vmx` process memory — the information-disclosure primitive of the in-the-wild "ESXicape" chain (VMSA-2025-0004).

## Mechanism

!!! note
    The Host-Guest File System (HGFS) is a paravirtual transport that lets a guest
    request file operations against shared folders mediated by the host `vmx`
    process. The isolation invariant is that any length, offset, or count field a
    guest places into an HGFS request packet must be validated against the actual
    bounds of the host-side buffer *before* the host reads from or copies that
    memory back to the guest. CVE-2025-22226 is an out-of-bounds **read**
    (CWE-125): the HGFS request handler trusts a guest-controlled size/offset and
    reads past the end of an in-process buffer, returning adjacent `vmx` heap/stack
    contents in the reply. Nothing here writes memory — but the leak defeats ASLR
    and exposes pointers/secrets that turn a separate memory-corruption bug into a
    reliable escape. In the disclosed attack chain this was the "read" half that
    fed the VMCI corruption (CVE-2025-22224) and kernel-write (CVE-2025-22225)
    primitives.

This is the classic "trusted length field over a shared device channel" pattern
that recurs across guest-to-host info leaks; see
[Info leak / pointer leak / ASLR bypass](../mitigation/info-leak-pointer-leak-aslr-bypass.md)
and the read-side double-fetch concern in
[Double-fetch shared-memory ring TOCTOU](../primitive/double-fetch-shared-memory-ring-toctou-from-guest-memory.md).

## Walkthrough

Public reference: VMSA-2025-0004 and Microsoft Threat Intelligence (MSTIC)
disclosure; later corroborated by toolkit analysis describing "HGFS for
information leaking." Conceptual, non-weaponized path:

??? example "High-level conceptual steps"
    1. From a guest VM (with the privileges needed to drive HGFS), craft an HGFS
       request packet whose declared length/offset exceeds the host-side buffer
       the handler will service it from.
    2. The host `vmx` HGFS handler uses the guest-supplied size without a
       sufficient bounds check, reading past the intended buffer.
    3. The reply returned to the guest contains the over-read bytes — adjacent
       host process memory (heap chunks, pointers, configuration/secret material
       from the VMX configuration file context).
    4. The guest harvests leaked host pointers to defeat ASLR, supplying the
       address knowledge required by a paired corruption primitive.

!!! warning
    This is a patched, in-the-wild issue documented for the bug *class*. No
    offsets, packet field layouts, or PoC are provided. The takeaway is that an
    info-leak alone does not execute code; it is dangerous as the reconnaissance
    stage of a multi-bug escape.

## Detection

- Host telemetry: anomalous HGFS request volume or malformed HGFS packets from a
  guest; correlate with `vmware.log` / `vmkernel` warnings about oversized or
  rejected HGFS operations.
- `vmx` worldlet instability: crashes, core dumps, or assertion failures in the
  `vmx` process shortly after unusual shared-folder / HGFS activity.
- Chain IOC relevance: CVE-2025-22224/22225/22226 were exploited in the wild
  ("ESXicape"). Treat HGFS over-read attempts as a potential leak stage feeding a
  VMCI corruption attempt — look for HGFS anomalies *followed by* `vmx` worldlet
  panics or VMCI device I/O anomalies on the same VM. CISA added these to the KEV
  catalog; ESXi-targeting ransomware actors have used the chain.
- If shared folders / HGFS are not in use, any HGFS traffic at all is suspicious.

## Mitigation

- Patch per VMSA-2025-0004: ESXi 7.0 → ESXi70U3s-24585291; ESXi 8.0 →
  ESXi80U2d-24585300 or ESXi80U3d-24585383; Workstation → 17.6.3; Fusion →
  13.6.3.
- Hardening: disable shared folders / HGFS where not required to remove the
  transport entirely. Constrain who can obtain VM-admin-level access (the
  precondition for the attack).
- Defense-in-depth: keep `vmx` worldlet sandboxing enabled and monitored so a
  leak does not silently progress into the corruption stage.

## References

- [VMSA-2025-0004 (Broadcom support portal)](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/25390)
- [Tenable: CVE-2025-22224/22225/22226 zero-days in VMware ESXi, Workstation and Fusion](https://www.tenable.com/blog/cve-2025-22224-cve-2025-22225-cve-2025-22226-zero-day-vulnerabilities-in-vmware-esxi)
- [Qualys ThreatPROTECT: ESXi/Workstation/Fusion added to CISA KEV](https://threatprotect.qualys.com/2025/03/05/vmware-esxi-workstation-and-fusion-vulnerabilities-added-to-cisa-kev-cve-2025-22224-cve-2025-22225-cve-2025-22226/)
