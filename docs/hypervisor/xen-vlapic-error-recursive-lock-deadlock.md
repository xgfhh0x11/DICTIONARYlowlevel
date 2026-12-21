# Xen vlapic_error recursive-lock deadlock (CVE-2024-45817)

> XSA-462: an APIC error interrupt configured with an illegal vector raises a second error while the first is still being handled, causing `vlapic_error()` to try to take a non-recursive lock it already holds — deadlocking Xen.

## Mechanism

!!! note "Bug class: re-entrant error path takes a non-recursive lock"
    The security/availability invariant here is that emulated-APIC error
    handling must always make forward progress. In x86 APIC architecture, when
    the LVT error entry is programmed with an **illegal vector**, delivering an
    error interrupt is itself an error condition — which raises *another* error.
    Xen's `vlapic_error()` runs while holding the spinlock that protects the
    virtual APIC state register. If handling the first error recurses into the
    same path, the code attempts to acquire that lock a second time. The lock is
    **not recursive**, so instead of cleanly reporting the nested error, the
    CPU spins forever on a lock it already owns. The boundary crossed is
    availability: a single guest stalls a physical CPU inside the hypervisor.

The trigger is fully guest-controlled (a guest writes a bad LVT error vector),
which is why a malicious or merely buggy guest can reach it.

## Walkthrough

!!! warning "Conceptual only"
    Drawn from the public, patched XSA-462 advisory. No exploit code.

Logical sequence the advisory describes:

1. An **HVM or PVH** guest programs its local-APIC LVT error register with an
   illegal interrupt vector.
2. An error condition fires; Xen enters `vlapic_error()` and takes the vlapic
   lock to update the error-status register.
3. Recording that error itself raises a further error (because the configured
   error vector is illegal), re-entering the error path.
4. The re-entered path tries to take the **same** non-recursive lock → the
   physical CPU deadlocks inside Xen.

Impact: host **Denial of Service** (a wedged pCPU; no privilege escalation or
information disclosure is claimed). The fix breaks the recursion so the nested
error cannot attempt to re-acquire the held lock.

## Detection

- A hung/unresponsive host or a pCPU pinned at 100% with no progress, correlated
  with a specific guest's activity, is the primary symptom.
- Watchdog / NMI-watchdog lockup messages on the affected pCPU; Xen hung-task or
  soft-lockup style warnings if enabled.
- Only **HVM/PVH** guests can reach this; PV guests cannot. Scope detection to
  hosts running HVM/PVH on Xen 4.5+.
- From a monitoring standpoint, sudden loss of a CPU from the scheduler's
  runnable set without an orderly offline event is a useful anomaly signal.

## Mitigation

- **Patch.** Apply XSA-462 (`xsa462.patch`) for your branch — the only complete
  fix. Vulnerable: Xen 4.5 and later (x86). Xen 4.4 and older are not affected.
- On unpatched hosts, restrict untrusted HVM/PVH guests; there is no safe
  configuration knob that disables the affected emulated-APIC path.
- Keep host watchdogs enabled so a wedged pCPU is at least observable and the
  host can be recovered/rebooted promptly.

## References

- [Xen Security Advisory XSA-462 (CVE-2024-45817)](https://xenbits.xen.org/xsa/advisory-462.html)
- [NVD: CVE-2024-45817](https://nvd.nist.gov/vuln/detail/CVE-2024-45817)
