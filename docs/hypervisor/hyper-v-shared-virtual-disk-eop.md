# Hyper-V Shared Virtual Disk EoP (CVE-2024-43624)
> An untrusted-pointer-dereference in Windows Hyper-V Shared Virtual Disk handling lets an attacker with low privileges elevate to SYSTEM in the context of the Hyper-V Shared Virtual Disk functionality (CVE-2024-43624, CWE-822, CVSS 8.8, November 2024).

## Mechanism

!!! note "Bug class / invariant"
    **Shared Virtual Disk (Shared VHDX)** lets multiple Hyper-V VMs attach the
    same virtual disk — the building block for guest clustering. Servicing this
    feature requires the host-side storage path to interpret descriptors and
    pointers that ultimately trace back to a less-trusted (guest/low-privilege)
    source.

    Microsoft classifies CVE-2024-43624 as **CWE-822, untrusted pointer
    dereference**. The broken invariant is **pointer provenance/validation**: a
    pointer value that originates from, or is influenced by, an untrusted side is
    dereferenced by the host without being fully validated as pointing into a
    legitimate, owned object. Closely related to an
    [out-of-bounds write](../primitive/out-of-bounds-write.md) in effect, an
    untrusted pointer dereference lets the attacker steer *where* a host-side
    read or write lands.

    The boundary crossed is **privilege**: the vulnerable code runs in the
    privileged Hyper-V Shared Virtual Disk context, so controlling the
    dereferenced pointer turns into a controlled read/write — and ultimately
    **SYSTEM-level** code execution — in that context. Microsoft's CVSS vector
    (8.8, `AV:N`/`AC:L`/`PR:L`/`UI:N`, high C/I/A) reflects a low-privilege
    attacker reaching the disk-sharing surface and elevating; the practical
    framing is a guest/low-priv -> host SYSTEM elevation via the shared-disk path.

!!! warning
    Untrusted-pointer-dereference bugs are powerful: a single controlled pointer
    is often enough to bootstrap an arbitrary read/write primitive, so this EoP
    should be treated as high-impact even though it is not labeled "RCE."

## Walkthrough

High-level only. Microsoft's advisory names the class (untrusted pointer
dereference in Shared Virtual Disk) without publishing a trigger; the steps below
are the generic shape and contain no offsets or field layouts.

??? example "Conceptual flow (untrusted pointer dereference, CWE-822)"
    ```text
    1. Reach the Hyper-V Shared Virtual Disk servicing path from a low-priv /
       guest context that is permitted to interact with a shared VHDX attachment.

    2. Supply a request whose structure carries a pointer-like field that the
       host trusts and later dereferences (provenance not fully validated).

    3. Set that field to reference attacker-chosen host memory; the host
       dereferences it -> a read or write at an attacker-influenced location
       (controlled-pointer primitive).

    4. Use the controlled dereference (corrupt a function pointer / object field)
       to redirect execution in the privileged Shared Virtual Disk context
       -> SYSTEM-level code execution.
    ```

Affected per the advisory: a range of Windows 10/11 and Windows Server builds
with the Hyper-V role; remediated by the November 2024 cumulative updates.

## Detection

- Host EDR/kernel telemetry: SYSTEM-context activity originating from the Hyper-V
  storage/shared-disk path that does not match normal storage I/O behavior.
- Bugcheck / Windows Error Reporting clusters in the Hyper-V Shared VHDX servicing
  components (bad pointer dereference, access violations) indicating failed
  attempts.
- Behavioral: a low-privileged or guest-side context issuing malformed or
  anomalous shared-virtual-disk requests, especially dense/repeated sequences
  consistent with probing the validation gap.
- Inventory exposure: alert on VMs configured with Shared VHDX attachments on
  unpatched hosts.

## Mitigation

- **Apply the November 2024 cumulative update** (KBs include KB5046615, KB5046613,
  KB5046633, KB5046617, KB5046616 for the respective builds). The fix adds the
  missing pointer validation in the Shared Virtual Disk path.
- Reduce attack surface where feasible: only enable Shared VHDX for workloads that
  require guest clustering, and restrict which low-privileged/guest contexts can
  reach the shared-disk interface until patched.
- Defense-in-depth: keep VBS/HVCI enabled on hosts; these raise the cost of
  turning a controlled dereference into reliable code execution but do not replace
  the patch.

## References

- [MSRC — CVE-2024-43624: Windows Hyper-V Shared Virtual Disk Elevation of Privilege Vulnerability](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-43624)
- [Wiz — CVE-2024-43624 impact, exploitability, and mitigation](https://www.wiz.io/vulnerability-database/cve/cve-2024-43624)
- [Rapid7 — CVE-2024-43624: Windows Hyper-V Shared Virtual Disk Elevation of Privilege](https://www.rapid7.com/db/vulnerabilities/microsoft-windows-cve-2024-43624/)
