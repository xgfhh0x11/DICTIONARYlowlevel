# VMware PVNVRAM use-after-free (CVE-2020-3963)

> A use-after-free in the paravirtual NVRAM (PVNVRAM) backing lets a guest read privileged hypervisor memory.

## Mechanism

!!! note "The invariant that is crossed"
    PVNVRAM is the paravirtualized non-volatile RAM the hypervisor exposes to the
    guest. The boundary protected is **guest → hypervisor memory confidentiality**.
    CVE-2020-3963 is a use-after-free: an object backing the PVNVRAM is freed but
    a stale reference is still used by a subsequent operation. When the freed
    allocation is reclaimed by other hypervisor data, the dangling access reads
    that reclaimed memory and surfaces it back to the guest — an information leak
    of privileged host memory. The temporal-safety invariant (no access after
    free) is violated, and because the reclaimed memory can contain hypervisor
    secrets, the confidentiality boundary breaks.

VMware rated this Moderate (CVSS 5.9) — *read* of privileged memory, not direct
code execution; "additional conditions beyond the attacker's control" are needed.

## Walkthrough

High-level, from VMSA-2020-0015 (reported by Cfir Cohen, Google Cloud security):

1. From a guest with local access, drive the PVNVRAM interface so the backing
   object is freed while a reference to it remains live.
2. Cause the freed allocation to be reused for other hypervisor state (heap
   grooming / timing — the "additional conditions").
3. Trigger the stale-reference read; the data returned to the guest now contains
   the contents of the reclaimed hypervisor allocation, leaking privileged
   information.

The use-after-free primitive is generic (see `../primitive/use-after-free.md`);
exact lifecycle details are not reproduced.

## Detection

- `vmware.log` / `vmkernel.log` entries showing PVNVRAM-related assertions or
  VMX instability.
- Host memory-integrity or heap-hardening telemetry flagging use of freed
  allocations (e.g. quarantine/poison hits if enabled).
- Anomalous NVRAM access patterns from a guest, or repeated NVRAM operations
  consistent with heap grooming.

## Mitigation

- Apply VMSA-2020-0015 fixes: ESXi 6.5/6.7/7.0, Workstation 15.5.2, Fusion
  11.5.2 or later.
- Generic temporal-safety defenses: hardened allocators with delayed reuse /
  poisoning reduce exploitability of UAF leaks.
- Limit exposure of NVRAM-backed state to untrusted guests where configurable.

## References

- [VMSA-2020-0015 (VMware advisory)](https://www.vmware.com/security/advisories/VMSA-2020-0015.1.html)
- [Tenable: CVE-2020-3963](https://www.tenable.com/cve/CVE-2020-3963)
- [Rapid7: CVE-2020-3963](https://www.rapid7.com/db/vulnerabilities/vmsa-2020-0015-cve-2020-3963/)
