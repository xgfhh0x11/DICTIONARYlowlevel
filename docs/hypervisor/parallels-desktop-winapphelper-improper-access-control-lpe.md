# Parallels Desktop WinAppHelper improper access control LPE (CVE-2021-34864)

> A low-privileged guest process could reach the WinAppHelper component, which lacked proper access control, and escalate privileges into the hypervisor's context.

## Mechanism

!!! note
    Parallels Tools acts as a communication proxy between the host (macOS) and the guest OS, supporting "coherence" features such as launching and integrating guest Windows applications. The WinAppHelper component is part of that guest<->host plumbing and is reachable over an IPC channel (named-pipe / local endpoint).

    The broken invariant is access control on that endpoint: the helper trusted requests arriving on its IPC channel without adequately verifying that the requester was authorized. Per the ZDI advisory, "the issue results from the lack of proper access control." Because a low-privileged process inside the guest could connect to and drive WinAppHelper, it could invoke privileged functionality the channel exposed. ZDI notes an attacker can "escalate privileges and execute arbitrary code in the context of the hypervisor" — so the missing authorization check is what lets a low-trust guest principal cross into the higher-privileged Parallels component boundary.

## Walkthrough

This was a Pwn2Own 2021 entry (ZDI-21-1000), credited to Sunjoo Park (grigoritchy). Only the high-level, public advisory shape is given here — no weaponized detail:

1. An attacker first obtains the ability to run low-privileged code inside the guest (the documented precondition).
2. That code connects to the WinAppHelper IPC endpoint exposed by Parallels Tools.
3. Because the endpoint does not properly authenticate/authorize the caller, the attacker sends requests that exercise privileged helper functionality.
4. The lack of access control allows escalation, with the advisory describing code execution in the context of the hypervisor.

??? example "Fix shape (conceptual)"
    Parallels addressed the issue in Parallels Desktop 17 (with an interim/"inconvenient" mitigation reported publicly for older versions). The defensive pattern for this bug class is to authenticate and authorize every caller on a privileged IPC endpoint and to constrain the operations a guest-side client may request, rather than implicitly trusting the channel.

!!! warning
    Conceptual entry only. This is an access-control / improper-authorization flaw on an IPC endpoint (CWE-284 class), not a memory-corruption primitive — the named-pipe vector and "hypervisor context" framing come directly from the public ZDI advisory; exact internals are intentionally omitted.

## Detection

- On hosts running Parallels Desktop, inventory the installed version; 16.x and earlier (pre-17) are the relevant exposure window.
- Monitor guest-side process behavior for unexpected connections to Parallels Tools / WinAppHelper IPC endpoints from low-privilege processes, and for privilege transitions that follow such IPC activity.
- Endpoint/host telemetry: alert on Parallels helper processes spawning unexpected child processes or performing actions inconsistent with normal coherence-feature usage.
- Treat any guest able to run arbitrary low-priv code as able to attempt this; detection is best paired with version inventory.

## Mitigation

- **Patch / upgrade.** Update Parallels Desktop to version 17 or later, which addresses CVE-2021-34864. Apply any vendor interim guidance for versions that cannot be upgraded immediately.
- **Reduce guest trust.** Do not run untrusted code in guests that have Parallels Tools installed; disable coherence/shared-application integration features where not required.
- **Constrain IPC.** Where configurable, limit which guest principals can reach host-integration helpers.
- Keep guests patched so an attacker cannot easily obtain the low-privilege foothold the exploit assumes.

## References

- [ZDI-21-1000 — (Pwn2Own) Parallels Desktop WinAppHelper Improper Access Control Privilege Escalation Vulnerability](https://www.zerodayinitiative.com/advisories/ZDI-21-1000/)
- [NVD — CVE-2021-34864](https://nvd.nist.gov/vuln/detail/CVE-2021-34864)
- [Threatpost — Parallels Offers 'Inconvenient' Fix for High-Severity Bug](https://threatpost.com/parallels-inconvenient-fix/168997/)
