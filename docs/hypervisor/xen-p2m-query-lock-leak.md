# Xen p2m query lock leak (CVE-2018-19964)

> Xen XSA-277 / CVE-2018-19964: certain failure paths of the x86 p2m (physical-to-machine) query helper return without releasing the p2m lock, leaving it held forever — a malicious HVM/PVH guest can deadlock the whole host (DoS).

## Mechanism

!!! note
    The internal helper that looks up a domain's p2m mapping acquires the p2m
    lock by default to keep the query consistent. The invariant is that every
    return path releases the lock it took. XSA-277 is a **lock-leak on error
    paths**: specific failure branches return without dropping the p2m lock. Once
    leaked, the lock is held indefinitely; the next acquirer (including the
    hypervisor servicing other guests) blocks forever, deadlocking the host.

The boundary crossed is host availability: a guest-reachable error path subverts
the locking discipline that keeps the hypervisor live.

## Walkthrough

Public reference: Xen Security Advisory 277 and NVD CVE-2018-19964 (Paul Durrant,
Citrix). Conceptual path (advisory states the class):

1. From an HVM/PVH guest, drive an operation that routes the p2m query helper
   into one of the failure paths that omits the unlock.
2. The p2m lock is leaked and remains held.
3. Subsequent p2m operations across the host block on the leaked lock, producing
   a hypervisor-wide deadlock / DoS.

!!! warning
    Historical, patched issue documented for the bug class. Conceptual only.

## Detection

- Host hangs / unresponsive hypervisor with vCPUs stuck waiting on a p2m lock,
  correlated with a single guest triggering p2m failure paths.
- Watchdog timeouts; stuck-lock diagnostics in hypervisor debug output.

## Mitigation

- Apply `xsa277.patch` (xen-unstable and Xen 4.11.x), which releases the lock on
  all failure paths.
- Affected: Xen 4.11+, x86 only, systems running untrusted HVM/PVH guests
  (PV-only systems unaffected; ARM unaffected). Run only PV guests if patching is
  not immediately possible.

## References

- Xen Security Advisory 277, "x86: incorrect error handling for guest p2m
  queries leaks the p2m lock", <https://xenbits.xen.org/xsa/advisory-277.html>
- NVD, CVE-2018-19964, <https://nvd.nist.gov/vuln/detail/CVE-2018-19964>
