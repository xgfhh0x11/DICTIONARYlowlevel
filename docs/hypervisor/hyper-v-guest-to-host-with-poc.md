# Hyper-V guest-to-host with PoC (2023)

> CVE-2023-36427: a Windows Hyper-V Elevation of Privilege bug from the November 2023 Patch Tuesday (CVSS 7.0, local, high attack complexity) that can result in SYSTEM. Deep public technical internals are limited, so the exploitation specifics below are kept conceptual.

## Mechanism

!!! note "Bug class and boundary"
    **Component:** Windows Hyper-V. Microsoft's advisory classifies this as a Hyper-V Elevation of Privilege vulnerability addressed in the 14 November 2023 security update. The exact vulnerable module/function is **not detailed in public Microsoft material**.

    **Trust boundary:** Hyper-V EoP bugs of this shape sit on the boundary between a guest/partition and the host VMM stack (the user-mode `vmwp.exe` worker process and the kernel virtualization drivers `Vid.sys`/`vmbus`). Microsoft's metrics describe a **local** vector with **high attack complexity**; ZDI explicitly cautioned for November 2023 that it was "not entirely clear" all the Hyper-V EoP bugs could be launched from a guest OS. So treat "guest-to-host" as the bug *class* this item documents rather than a Microsoft-confirmed property of this specific CVE.

    **Vuln class:** not publicly disclosed by Microsoft for this CVE. EoP-to-SYSTEM Hyper-V bugs in this era are typically memory-safety issues (OOB / type confusion / overflow) in device emulation or the VID broker surface, but the precise class for CVE-2023-36427 is **unverified**.

!!! warning "Limited public detail / PoC claim"
    The slug/title references a "PoC," but no widely-cited, vetted public proof-of-concept specific to CVE-2023-36427 was confirmed during research. Do not treat any claimed PoC for this CVE as verified. The verified facts are: CVE id, Hyper-V EoP classification, CVSS 7.0, local vector, high complexity, can lead to SYSTEM, and the November 2023 patch date.

## Walkthrough

Because Microsoft did not publish the internal mechanism, only the *general* Hyper-V EoP reproduction pattern is described here, marked conceptual:

1. A local authenticated principal (potentially a privileged context inside a guest, per the general EoP-from-guest pattern) reaches a host-side emulation or broker surface — for example via VMBus messages, a VID/IOCTL path, or an emulated device port.
2. A malformed or out-of-spec request is delivered to that surface.
3. The host component mishandles the input (memory-safety class unverified), yielding a state that can be steered toward code execution at SYSTEM on the host partition.
4. **Patch:** the 14 November 2023 cumulative update fixes the issue; the specific code change is not public.

No representative exploit fragment is provided because no authoritative public source describing the vulnerable code was located — synthesizing one would risk fabrication.

## Detection

- **Patch state:** confirm the November 2023 cumulative update is installed on all Hyper-V hosts (`Get-HotFix`, `winver`); cross-check the host build against the MSRC advisory's affected-products list.
- **Host integrity:** monitor Hyper-V hosts for unexpected bugchecks, `vmwp.exe` crashes, or pool-corruption signatures, which can indicate failed exploitation attempts against host-side emulation.
- **Guest-side hygiene:** since the realistic entry point is a compromised/malicious guest, treat any guest running attacker code as a potential launch point and watch for anomalous VMBus / device-emulation activity correlated with host instability.
- **EDR:** alert on local processes on the host pivoting into Hyper-V management/IOCTL surfaces from non-virtualization-management binaries.

## Mitigation

- **Apply the November 2023 (14 Nov 2023) security update** — the authoritative fix per MSRC. Verify against the advisory's affected-products list for your exact Windows / Windows Server build.
- **Defense-in-depth:** run only trusted workloads in guests on sensitive hosts; isolate multi-tenant hosts; apply least privilege so a low-privilege local context cannot easily reach Hyper-V broker/emulation surfaces.
- **Monitoring:** keep the detection signals above in place; high attack complexity reduces but does not eliminate risk.

## References

- [MSRC — CVE-2023-36427 (Windows Hyper-V Elevation of Privilege)](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-36427)
- [GitHub Advisory Database — GHSA-jxwh-w46f-545j (CVE-2023-36427)](https://github.com/advisories/GHSA-jxwh-w46f-545j)
- [ZDI — The November 2023 Security Update Review](https://www.thezdi.com/blog/2023/11/14/the-november-2023-security-update-review)
- [Rapid7 — CVE-2023-36427](https://www.rapid7.com/db/vulnerabilities/msft-cve-2023-36427/)
