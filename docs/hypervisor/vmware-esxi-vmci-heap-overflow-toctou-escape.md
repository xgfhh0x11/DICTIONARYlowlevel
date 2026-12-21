# VMware ESXi VMCI heap overflow TOCTOU escape (CVE-2025-22224)

> A time-of-check/time-of-use race in the Virtual Machine Communication Interface (VMCI) yields a host heap overflow, giving a guest VM-admin code execution as the host `vmx` process — the memory-corruption core of the in-the-wild "ESXicape" chain (VMSA-2025-0004, CVSS 9.3).

## Mechanism

!!! note
    VMCI is a fast datagram/queue-pair channel between guest and the host `vmx`
    process. Request structures and queue-pair descriptors live partly in memory
    the guest can still modify after submission. The isolation invariant is that a
    size/length field validated by the host must remain authoritative through the
    time the host *uses* it to size or bound a host-side allocation/copy. CVE-2025-
    22224 is a TOCTOU (CWE-367) double-fetch: the host checks a length once, then
    re-reads (or relies on) a guest-mutable value when performing the copy. By
    flipping the value between check and use, the guest makes the host write more
    than the validated bytes — a heap buffer overflow (CWE-787 / CWE-122) in the
    `vmx` process. Corrupting adjacent heap metadata or object pointers turns the
    overflow into control-flow hijack as `vmx`, crossing the guest→host boundary.

This combines two catalogued primitives:
[Double-fetch shared-memory ring TOCTOU](../primitive/double-fetch-shared-memory-ring-toctou-from-guest-memory.md)
(the race) and [Heap buffer overflow](../primitive/heap-buffer-overflow.md) (the write). It is
closely related to the earlier
[VMware VMCI integer underflow out-of-bounds write](vmware-vmci-integer-underflow-out-of-bounds-write.md).

## Walkthrough

Public reference: VMSA-2025-0004 and Microsoft Threat Intelligence (MSTIC);
toolkit analysis describes "VMCI for memory corruption." Conceptual,
non-weaponized path:

??? example "High-level conceptual steps"
    1. From a guest with VM-admin privileges, set up a VMCI queue-pair / datagram
       request whose size field is placed in memory the guest still controls.
    2. Let the host validate the size (time-of-check) as within bounds.
    3. Win the race: mutate the size to a larger value before the host consumes it
       to bound the copy (time-of-use).
    4. The host copies more than the host buffer holds — a heap overflow in `vmx`.
    5. Combined with a heap-grooming layout (and the HGFS leak of CVE-2025-22226
       for addresses), the overflow corrupts a chosen object and redirects
       execution to attacker code running as `vmx`.

!!! warning
    Patched, exploited-in-the-wild issue documented for the bug *class*. No race
    windows, struct offsets, grooming recipe, or PoC are provided. Reliability of
    such a TOCTOU depends on a leak and grooming, which is why it appeared as one
    link in a chain rather than a standalone exploit.

## Detection

- Host telemetry: `vmx` worldlet panics, segfaults, and core dumps correlated
  with VMCI device activity from a guest; `vmware.log` corruption/abort entries.
- VMCI I/O anomalies: abnormal queue-pair allocation patterns, rapid resubmission
  of requests with shifting size fields (the hallmark of a TOCTOU race being
  driven), or unusually high VMCI datagram volume from one VM.
- Heap-grooming signatures: bursts of VMCI allocations preceding a crash.
- Chain IOC relevance: this is the corruption stage of the in-the-wild
  "ESXicape" chain (CVE-2025-22224/22225/22226), exploited by ESXi-targeting
  ransomware actors and listed in CISA KEV. Correlate VMCI corruption signals
  with a preceding HGFS over-read (leak) and a following kernel-write / sandbox
  escape on the same VM — that sequence is the strong IOC, not any single event.

## Mitigation

- Patch per VMSA-2025-0004 (critical, CVSS 9.3): ESXi 7.0 → ESXi70U3s-24585291;
  ESXi 8.0 → ESXi80U2d-24585300 or ESXi80U3d-24585383; Workstation → 17.6.3.
  No safe workaround other than patching for the VMCI corruption itself.
- Hardening: restrict who can obtain VM-admin privileges (the precondition);
  isolate and segment the ESXi management network so a successful escape does not
  yield lateral movement.
- Defense-in-depth: keep `vmx` worldlet sandboxing enabled; monitor for the
  multi-stage chain signature above.

## References

- [VMSA-2025-0004 (Broadcom support portal)](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/25390)
- [Tenable: CVE-2025-22224/22225/22226 zero-days in VMware ESXi, Workstation and Fusion](https://www.tenable.com/blog/cve-2025-22224-cve-2025-22225-cve-2025-22226-zero-day-vulnerabilities-in-vmware-esxi)
- [Qualys ThreatPROTECT: ESXi/Workstation/Fusion added to CISA KEV](https://threatprotect.qualys.com/2025/03/05/vmware-esxi-workstation-and-fusion-vulnerabilities-added-to-cisa-kev-cve-2025-22224-cve-2025-22225-cve-2025-22226/)
