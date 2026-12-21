# Xen x86 IOMMU timeout mishandling (CVE-2021-28692)

> XSA-373: Xen spin-waits for x86 IOMMU command completion, but the action taken when a wait *times out* is wrong — on AMD the failure is hidden from callers, on Intel an unrelated guest may be marked crashed.

## Mechanism

!!! note "Bug class: incorrect failure handling on a hardware timeout"
    Programming an IOMMU (flushing TLBs, completing command-buffer entries)
    requires waiting for the hardware to acknowledge. Xen does this with
    bounded **spin-wait loops**. The security invariant: if the hardware does
    not complete in time, the caller must learn that the operation *failed* and
    refuse to treat stale/partial IOMMU state as authoritative. XSA-373 is a bug
    in what happens *after* a timeout is detected:

    - **AMD path:** higher-layer callers are **not notified** of the failure, so
      they proceed as though the IOMMU operation (e.g. a flush) succeeded. A
      device may then continue translating against stale mappings — a
      confidentiality/integrity boundary failure that can rise to privilege
      escalation or info leak.
    - **Intel path:** a guest **uninvolved** with the timeout may be
      incorrectly marked as crashed — a denial-of-service against an innocent
      domain.

    Only configurations with an active IOMMU and guests doing **device
    pass-through** are exposed.

## Walkthrough

!!! warning "Conceptual only"
    Based on the public, patched XSA-373 advisory; no exploit specifics.

Logical flow:

1. A pass-through guest induces IOMMU command/flush activity (map/unmap churn).
2. The IOMMU is slow or wedged enough that Xen's spin-wait loop hits its
   timeout.
3. **AMD:** the timeout is detected but the caller is told nothing; the system
   continues as if the flush completed — stale translations remain usable by the
   device.
4. **Intel:** a domain not responsible for the stall is marked crashed.
5. Net impact (per advisory): a malicious guest **may elevate to host
   privilege, cause host/guest DoS, or cause information leaks.**

The fix makes timeout handling propagate failure correctly to callers and stop
mis-attributing crashes.

## Detection

- Hypervisor logs reporting **IOMMU timeout** / flush-wait timeouts, especially
  on AMD where they may otherwise be silently swallowed.
- Unexpected "domain crashed" events on Intel hosts for guests that had no fault
  of their own — correlate crash timing with another guest's passthrough I/O.
- IOMMU IO_PAGE_FAULT or VT-d fault-recording events that appear after a flush
  was believed to have completed (a sign stale mappings stayed live).
- Scope to x86 hosts with an active IOMMU and at least one passthrough guest;
  hosts without passthrough are not exposed.

## Mitigation

- **Patch.** Apply the XSA-373 series for your Xen branch (fixes across stable
  4.11–4.15 and unstable). All Xen from 3.2 onward is affected; the patch is the
  only complete remediation.
- **Reduce surface:** avoid raw device pass-through to untrusted guests on
  unpatched hosts; prefer mediated/paravirtual devices.
- Keep IOMMU/ACS isolation enabled and monitor IOMMU fault logs as above.

## References

- [Xen Security Advisory XSA-373 (CVE-2021-28692)](https://xenbits.xen.org/xsa/advisory-373.html)
- [NVD: CVE-2021-28692](https://nvd.nist.gov/vuln/detail/CVE-2021-28692)
