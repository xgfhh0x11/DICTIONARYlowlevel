# Hyper-V input-validation guest-to-host RCE (CVE-2019-0620)

> A family of Hyper-V guest-to-host RCEs (CVE-2019-0620 and siblings) caused by the host failing to validate input from an authenticated guest driving synthetic-device paths.

## Mechanism

!!! note "Bug class / invariant"
    Hyper-V's synthetic devices are exposed to the guest over **VMBus**; the guest talks to
    *Virtualization Service Providers* (VSPs) in the parent partition through ring buffers,
    and much of the per-VM handling lives in the user-mode worker process (`vmwp.exe`). The
    boundary invariant is identical across this family: **any value, length, offset, or
    descriptor a guest places into a VMBus channel or device request is untrusted and must be
    validated before the host acts on it.**

    CVE-2019-0620 — and its siblings CVE-2019-0709, CVE-2019-0719, and CVE-2019-0722 — are
    all classified as **improper input validation** (CWE-20): *"a remote code execution
    vulnerability exists when Windows Hyper-V on a host server fails to properly validate
    input from an authenticated user on a guest operating system."* A privileged guest user
    crafts a request whose fields violate an assumption the host code relies on, pushing the
    host out of bounds and converting a parsing bug into host code execution.

These are *adjacent* (S:C, scope-changed) bugs: the attacker is "on" the guest but the impact
lands on the host partition, so they are guest-to-host **escapes**, not in-guest privilege bugs.

## Walkthrough

!!! warning "Conceptual only"
    Microsoft did not publish exploit-level internals for this set; the description below is
    the high-level model implied by the public CVE text and Hyper-V's documented synthetic-
    device architecture. No offsets or exploit code are given.

1. **Open a synthetic-device channel.** A privileged user in the guest interacts with a
   synthetic device (the family targets the synthetic-device input-validation surface) over
   VMBus, controlling the contents of the ring-buffer messages it sends to the host VSP.
2. **Submit malformed input.** The guest sends a request whose embedded length/index/offset
   or structure is inconsistent with the real buffer or object on the host side.
3. **Host trusts the field.** Because the host fails to validate that field, it computes an
   address or size from attacker data and performs an out-of-bounds memory operation in the
   parent partition's worker process or supporting kernel component.
4. **Escalate to RCE.** The attacker shapes the resulting corruption into control over host
   execution, completing a guest-to-host escape.

??? example "The missing check (illustrative pseudo-logic)"
    ```text
    # HOST VSP message handler (conceptual)
    msg = recv_from_vmbus_ring()        # guest-controlled
    idx = msg.slot_index                # untrusted
    # MISSING: if idx >= ARRAY_LEN: reject
    table[idx] = msg.value              # OOB write when idx is out of range
    ```
    The vulnerability is the absent range check, not any single emulated instruction.

## Detection

!!! note "Host / telemetry signals"
    - **Worker-process instability:** `vmwp.exe` crashes/restarts or `vmms` errors tied to a
      single guest are a primary anomaly; capture host crash dumps.
    - **Hyper-V event channels:** watch `Microsoft-Windows-Hyper-V-Worker`,
      `-VMMS`, and VMBus/VSP-related operational logs for malformed-message or channel-reset
      events correlated with guest activity.
    - **EDR on the host:** flag the per-VM worker process doing anything beyond device
      servicing (process creation, anomalous memory, new network/file handles).
    - **Guest-side heuristics:** a guest issuing high volumes of malformed synthetic-device
      requests, or repeatedly resetting VMBus channels, is suspicious.

## Mitigation

!!! note "Patch & hardening"
    - **Patch the host.** Microsoft addressed CVE-2019-0620 (and the related
      CVE-2019-0709 / -0719 / -0722) in 2019 cumulative updates; patching is the main control.
    - **Reduce attack surface:** disable or avoid exposing synthetic devices the workload does
      not need; only attach required integration/devices to untrusted guests.
    - **Keep host exploit-mitigations on:** the worker process runs sandboxed and with CFG/ACG
      and similar protections — keep them enabled so a memory bug is harder to weaponize.
    - **Treat the host as a trust boundary:** restrict who may run untrusted guests and limit
      management-plane exposure; segment multi-tenant hosts.

## References

- [NVD — CVE-2019-0620](https://nvd.nist.gov/vuln/detail/CVE-2019-0620)
- [Rapid7 — CVE-2019-0620 (Hyper-V RCE)](https://www.rapid7.com/db/vulnerabilities/msft-cve-2019-0620/)
- [Rapid7 — CVE-2019-0709 (Hyper-V RCE)](https://www.rapid7.com/db/vulnerabilities/msft-cve-2019-0709/)
- [Rapid7 — CVE-2019-0719 (Hyper-V RCE)](https://www.rapid7.com/db/vulnerabilities/msft-cve-2019-0719/)
