# VMware ESXi ACPI TOCTOU OOB write (CVE-2020-3982)

> A time-of-check/time-of-use race in VMware's emulated ACPI device lets a privileged guest corrupt the VMX heap via an out-of-bounds write.

## Mechanism

!!! note "Bug class: TOCTOU race feeding an out-of-bounds write (CWE-367 + CWE-787)"
    The VMX user-space process emulates an ACPI device on behalf of the guest. When the
    guest submits a request, the emulation code reads a length/index field from a buffer
    that is **shared with (or re-readable by) the guest**, validates it, and then later
    uses it to index or copy into a host-side allocation. Because the validated value and
    the value actually used are read at two different moments, a second guest vCPU can
    mutate the field in the window between the **check** and the **use**. The bounds the
    emulator believed it enforced no longer hold at the moment of the write, so the copy
    lands past the end of the destination heap object. The boundary crossed is
    **guest -> host (VMX)**: the guest never gains direct host memory access, but it
    influences a host write primitive whose target offset escaped validation.

    The root invariant being violated is **"a value used for a memory access must be the
    same value that was bounds-checked."** Single-fetch (copy-then-validate-the-copy) or
    re-validation immediately before use is the structural fix.

## Walkthrough

??? example "High-level conceptual reproduction (from VMSA-2020-0023 / NVD)"
    All steps require a malicious actor with **administrative access inside the guest VM**
    (the documented precondition). The flow is conceptual only:

    1. **Locate the shared field.** Identify the ACPI request structure whose
       length/offset field is read by the host emulator more than once during a single
       operation.
    2. **Pin a racing thread.** Run two guest vCPUs: one issues the ACPI operation, the
       other repeatedly rewrites the length/offset field in the shared region.
    3. **Win the window.** The first vCPU passes validation with a small, in-bounds value;
       the racing vCPU flips it to an oversized value before the emulator performs the
       copy/index.
    4. **Out-of-bounds write.** The host writes past the bounds of its heap allocation.
       The simplest outcome is a `vmx` crash (panic / core dump); a carefully groomed heap
       can instead corrupt adjacent metadata or pointers.

    !!! warning "Catalogue altitude"
        This entry deliberately omits the specific ACPI opcode, struct offsets, the exact
        race timing, and any heap-grooming layout. Per the advisory the realistic outcome
        is a crash; escalation to hypervisor-heap corruption is noted by VMware but is not
        a turnkey result.

## Detection

- **`vmware.log` (per-VM):** A successful race typically produces a VMX panic with a
  backtrace through ACPI device emulation, plus a generated core dump (`vmx-zdump.*`).
  Repeated VMX panics on a single VM are a strong signal of an exploitation attempt.
- **ESXi `vmkernel.log` / `hostd.log`:** Look for `vmx` process termination events and
  world (process) restarts correlated with a specific VM.
- **Crash cadence:** TOCTOU exploitation is probabilistic, so expect **bursts of repeated
  VMX crashes/restarts** as the attacker re-runs the race — distinct from a one-off
  guest-OS fault.
- **Core-dump triage:** Faulting address far outside the expected ACPI buffer, or
  corruption of adjacent heap chunk headers, is consistent with an OOB write rather than a
  benign null-deref.

## Mitigation

!!! note "Patch"
    Apply the fixed builds listed in **VMSA-2020-0023**: ESXi 6.5 / 6.7 / 7.0,
    Workstation 15.x, and Fusion 11.x (11.5.6) received fixes. Patching is the only
    complete remediation — the race is internal to the emulator.

- **Reduce attack surface:** Remove unused emulated devices where the guest workload does
  not require them, narrowing the VMX code reachable from the guest.
- **Least privilege in the guest:** The bug requires administrative access in the guest;
  limiting in-guest admin reduces who can trigger it (defense in depth, not a fix).
- **Isolate / monitor multi-tenant hosts:** Treat repeated VMX core dumps as a security
  event, not just a stability event.

## References

- [NVD: CVE-2020-3982](https://nvd.nist.gov/vuln/detail/CVE-2020-3982)
- [VMware Security Advisory VMSA-2020-0023](https://www.vmware.com/security/advisories/VMSA-2020-0023.html)
- [CWE-367: Time-of-check Time-of-use Race Condition](https://cwe.mitre.org/data/definitions/367.html)
- [CWE-787: Out-of-bounds Write](https://cwe.mitre.org/data/definitions/787.html)
