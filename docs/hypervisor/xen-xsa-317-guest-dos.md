# Xen XSA-317 (event-channel/hypercall) guest DoS

> Xen XSA-317 / CVE-2020-15566: incorrect error handling in event-channel port allocation can return an invalid "valid" port; a later access crashes the host — a guest-to-host denial of service.

## Mechanism

!!! note
    Xen allocates event-channel ports for a guest on demand. The isolation
    invariant is that allocation either returns a usable port or fails cleanly.
    XSA-317 is **incorrect error handling**: the port-allocation code fails to
    properly handle three failure cases — the port already being in use, a
    memory-allocation failure, and the port exceeding the supported limit — and
    can return a "valid" port that is actually invalid. A subsequent access to
    that event channel crashes the host ("will result to a crash when trying to
    access the event channel"). NVD: a guest OS user can cause a host OS crash
    because of incorrect error handling in event-channel port allocation.

This is the allocation-error sibling of the other event-channel bugs; see
[Xen PV hypercalls](xen-pv-hypercalls.md) and
[XSA-107 control-block mishandling DoS](xen-xsa-107-fifo-event-channel-control-block-mishandling-dos.md).

## Walkthrough

Public reference: Xen Security Advisory 317 and NVD CVE-2020-15566. Conceptual
path (illustrative; advisory states the class):

1. From a guest configured/allowed to use a large number of event channels (more
   than the default 1023), drive port allocation into the unchecked failure path
   — e.g. by exceeding the supported limit, or under host out-of-memory.
2. Allocation returns an invalid-but-"valid" port.
3. Trigger an access to that port; the host crashes (availability impact only).

Expected observable: host crash correlated with event-channel allocation as a
guest approaches/exceeds its event-channel limit, or under host OOM.

!!! warning
    Patched issue documented for the bug class. Conceptual only.

## Detection

- Alert on guests configured with event-channel limits above the default (1023),
  and on `EVTCHNOP_*` allocation activity approaching/exceeding limits.
- Watch host-side OOM conditions co-occurring with event-channel allocation.

## Mitigation

- Apply `xsa317.patch`. Affected per NVD: Xen 4.10.0 through 4.13.x. **Mitigation
  without patch:** keep event-channel limits at default (≤1023; 4095 on ARM, and
  4095 for 64-bit x86 PV if 32-bit kernel execution is prevented) — default
  xl/libxl configurations are not at risk. CVSS 3.1 6.5 (availability-only).

## References

- Xen Security Advisory 317, <https://xenbits.xen.org/xsa/advisory-317.html>
- NVD, CVE-2020-15566, <https://nvd.nist.gov/vuln/detail/CVE-2020-15566>
