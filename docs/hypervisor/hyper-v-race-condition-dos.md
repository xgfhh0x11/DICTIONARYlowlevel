# Hyper-V race-condition DoS (CVE-2022-22713)
> A local, authenticated user wins a timing race against the Windows Hyper-V hypervisor's handling of a shared resource, destabilizing the virtualization stack and denying service to its virtual machines (CVE-2022-22713, May 2022).

## Mechanism

!!! note "Bug class / invariant"
    A **race condition** ([race-condition](../primitive/race-condition.md), CWE-362
    "concurrent execution using shared resource with improper synchronization")
    occurs when two or more code paths touch the same Hyper-V state without an
    adequate lock or ordering guarantee. The correctness invariant being broken
    is *atomicity*: an operation that must observe a consistent view of a shared
    object can be interleaved by a concurrent operation so that one path acts on
    a stale, half-initialized, or already-released view of that state.

    In CVE-2022-22713 the attacker is a local, authenticated user who repeatedly
    drives the racing operations to **win the race** — i.e. land the malicious
    interleaving — pushing the hypervisor into an inconsistent state. Microsoft
    classifies the outcome as **denial of service** (no code execution, no
    privilege elevation): the impact bit is availability only
    (`A:P`/`A:H`, `C:N`, `I:N`).

    The boundary crossed is **availability isolation**: although the trigger runs
    inside one local context, destabilizing the *shared* Hyper-V hypervisor
    affects the host's ability to keep virtual machines running. Microsoft rated
    it low/medium severity (CVSS ~5.6 base, low confidentiality/integrity impact)
    and explicitly noted exploitation requires winning a race, which is
    non-deterministic and "complicated."

!!! warning
    The flaw was publicly disclosed. Because it is a race, exploitation is
    probabilistic — an attacker may need many attempts, and success is not
    guaranteed on any single try.

## Walkthrough

High-level only. Microsoft's advisory describes the class (race-condition DoS)
without publishing a trigger; the steps below are the generic shape of such a bug.

??? example "Conceptual flow (race-condition DoS)"
    ```text
    1. Identify a Hyper-V operation pair that both touch one shared object
       (e.g. a state/handle table entry) and rely on a window where the object
       is being created, transitioned, or torn down.

    2. From a local authenticated context, issue the two operations
       concurrently from separate threads, repeatedly, to widen and hit the
       unsynchronized window (the "race window").

    3. On a winning interleaving, one path observes the object in an
       inconsistent state (stale/partially updated) -> the hypervisor reaches an
       invalid internal state.

    4. The inconsistency manifests as a crash/hang of the virtualization stack
       -> denial of service for hosted VMs. No SYSTEM/host code execution.
    ```

Affected per the advisory: Windows 10 / 11 and Windows Server builds in the
20H2-era and later (e.g. Windows 10 21H1/21H2, Server 2019/2022 family).

## Detection

- Availability monitoring: unexpected hypervisor/VM stalls or bugchecks on a host
  correlated with a single local user session issuing dense, repetitive,
  multi-threaded Hyper-V operations (the grooming pattern of a race attempt).
- Windows Error Reporting / bugcheck telemetry pointing at the virtualization
  stack; repeated near-misses (transient errors) before a crash can flag
  race-window probing.
- EDR behavioral: a low-privileged process spinning tight loops of paired
  Hyper-V syscalls/IOCTLs across threads with no legitimate workload rationale.

## Mitigation

- **Apply the May 2022 cumulative update** (e.g. KB5013942 and the per-build
  equivalents) which corrects the synchronization in the affected Hyper-V path.
- Enforce least privilege on Hyper-V hosts: limit which local users can reach the
  affected interface, and isolate untrusted workloads from management hosts so a
  single tenant's race cannot starve neighbors.
- General hardening for race classes: keep the hypervisor patched (locking fixes
  are the only real remediation); availability-focused monitoring catches
  exploitation attempts but does not prevent them.

## References

- [MSRC — CVE-2022-22713: Windows Hyper-V Denial of Service Vulnerability](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-22713)
- [Rapid7 — CVE-2022-22713: Windows Hyper-V Denial of Service Vulnerability](https://www.rapid7.com/db/vulnerabilities/msft-cve-2022-22713/)
- [Rapid7 — Patch Tuesday, May 2022 (overview)](https://www.rapid7.com/blog/post/2022/05/10/patch-tuesday-may-2022/)
- [cybersecurity-help.cz — SB2022051040: Multiple vulnerabilities in Microsoft Windows Hyper-V (CVE-2022-22713)](https://www.cybersecurity-help.cz/vdb/SB2022051040)
