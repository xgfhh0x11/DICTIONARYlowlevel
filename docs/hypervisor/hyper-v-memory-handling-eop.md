# Hyper-V memory-handling EoP (CVE-2020-0917)

> A Hyper-V elevation-of-privilege bug (CVE-2020-0917, with sibling CVE-2020-0918) where the host mishandles an object in memory while servicing a guest, letting an authenticated attacker raise privileges across the partition boundary.

## Mechanism

!!! note "Bug class / invariant"
    "Improper handling of objects in memory" is Microsoft's standard phrasing for a temporal
    or spatial **memory-safety lifecycle defect** — a stale/dangling reference, a missing
    bounds or state check, or an object used after its owning context changed. In Hyper-V the
    relevant host code services requests originating from a guest (over VMBus / via the worker
    process and supporting kernel components). The invariant is that **the lifetime and bounds
    of any host object reachable from guest-influenced operations must be consistent regardless
    of the order or contents of guest requests.**

    CVE-2020-0917 (and the distinct CVE-2020-0918) are **elevation-of-privilege** issues:
    *"an elevation of privilege vulnerability exists when Windows Hyper-V on a host server
    fails to properly handle objects in memory."* They are adjacent-vector, authenticated bugs —
    the attacker influences host object handling to gain privileges they should not have on the
    host side of the boundary. Conceptually this class commonly reduces to a
    [use-after-free](../primitive/use-after-free.md) or a related state-confusion that yields a
    corruption primitive.

Unlike the input-validation RCE family, these are framed as EoP: the payoff is privilege gain
through the mishandled object rather than a clean guest-to-host code-execution path, though the
underlying memory-safety defect is the same kind of root cause.

## Walkthrough

!!! warning "Conceptual only"
    Microsoft published advisory-level information, not exploit internals, for this pair. The
    following is the high-level model consistent with the public "objects in memory" wording
    and Hyper-V's architecture. No offsets, struct fields, or exploit code are provided.

1. **Drive a guest-reachable host path.** An authenticated guest issues requests that cause the
   host to allocate, reference, or update an internal object on the parent-partition side.
2. **Desynchronize object state.** By ordering or shaping those requests, the attacker reaches a
   state where the host frees, reallocates, or re-interprets the object inconsistently — the
   "improper handling."
3. **Obtain a corruption primitive.** A dangling or mis-bounded reference is then exercised,
   giving the attacker influence over host memory contents or control data.
4. **Elevate privileges.** The primitive is shaped to gain elevated privileges on the host,
   crossing the intended isolation boundary.

??? example "State-confusion pattern (illustrative pseudo-logic)"
    ```text
    obj = lookup_or_create(guest_request)   # host object tied to guest action
    free_if(some_condition)                  # path A releases obj
    ...                                      # attacker re-enters via path B
    use(obj)                                 # MISSING: obj may already be freed -> UAF
    ```
    The defect is the missing "is this object still valid in this state?" check.

## Detection

!!! note "Host / telemetry signals"
    - **Host kernel / worker faults:** bugchecks or `vmwp.exe`/`vmms` crashes correlated to a
      specific guest's request patterns; collect crash dumps and pool-corruption indicators.
    - **Pool-corruption telemetry:** enable Special Pool / Driver Verifier in lab/repro to
      surface use-after-free and pool overruns in Hyper-V components.
    - **Hyper-V event logs:** `Microsoft-Windows-Hyper-V-Worker` / `-Hypervisor` /
      `-VMMS` anomalies (partition errors, unexpected object teardown) tied to one VM.
    - **EDR on the host:** alert on unexpected privilege changes or token/handle anomalies on
      the host originating around VM-servicing processes.

## Mitigation

!!! note "Patch & hardening"
    - **Apply the April 2020 updates.** Microsoft fixed CVE-2020-0917 and CVE-2020-0918 in the
      April 2020 cumulative updates for Windows 10 1809/1903/1909 and Windows Server 2019 —
      patching is the primary control.
    - **Keep kernel mitigations enabled:** HVCI/VBS, kernel CFG, and pool hardening raise the
      cost of turning a memory-handling bug into reliable privilege gain.
    - **Limit untrusted guests:** restrict who can run untrusted VMs on a host and segment
      multi-tenant hosts so an EoP stays contained.
    - **Monitor and patch promptly:** track the Hyper-V component versions of `vmwp.exe`,
      VMBus, and integration components against the patched builds.

## References

- [NVD — CVE-2020-0917](https://nvd.nist.gov/vuln/detail/CVE-2020-0917)
- [Rapid7 — CVE-2020-0917 (Hyper-V Elevation of Privilege)](https://www.rapid7.com/db/vulnerabilities/msft-cve-2020-0917/)
- [Microsoft Hyper-V Bounty Program](https://www.microsoft.com/en-us/msrc/bounty-hyper-v)
