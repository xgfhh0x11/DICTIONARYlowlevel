# VMware vprintproxy virtual printer host privilege escalation (CVE-2015-3650)

> A local privilege-escalation on the VMware host: when `vmware-vmx.exe` spawns the virtual-printer helper `vprintproxy.exe`, it supplies an invalid (NULL) DACL for the new process, so any low-privileged host user can open it and inject a thread, running code with the launching user's (often administrator) privileges. Fixed in Workstation 10.0.7 / 11.1.1.

## Mechanism

!!! note
    The VMware Virtual Printer feature lets a guest print to host printers; on the
    host side it is serviced by `vprintproxy.exe` (the ThinPrint/TPView-based
    proxy), spawned as a child of the VM's `vmware-vmx.exe`. The relevant security
    boundary here is **host-local**: a process object's DACL governs which host
    users may open it for `PROCESS_VM_WRITE` / `CREATE_THREAD` and thereby inject
    code into it.

    CVE-2015-3650 is an **insecure access-control / weak-DACL bug
    (CWE-732-style)**. During process setup `vmware-vmx.exe` builds a security
    descriptor but calls `SetSecurityDescriptorDacl` without supplying a valid
    pointer to an ACL — i.e. a **NULL DACL**. A NULL DACL is not "no access"; it
    means *everyone* gets full access. So `vprintproxy.exe` runs with the
    launching user's token (administrator, if an admin started the VM) but with an
    object DACL that lets *any* lower-privileged user open and modify it. A
    standard user injects a remote thread and executes code in that
    higher-privileged context — local privilege escalation on the host
    (CVSS v2 7.2, `AV:L/AC:L/Au:N/C:C/I:C/A:C`).

This is an access-control / DACL flaw rather than a memory-corruption bug, so it
stands apart from the device-emulation escapes; it is a useful contrast in how a
host-side helper process can become the weak link.

## Walkthrough

Public, patched issue. Conceptual reproduction from the cited write-up:

1. On a Windows host, an administrator (or higher-privileged user) starts a VM
   that has the virtual printer feature enabled; `vmware-vmx.exe` launches
   `vprintproxy.exe` with the inherited (privileged) token but a NULL DACL.
2. A separate, lower-privileged host user enumerates processes and finds the
   running `vprintproxy.exe`.
3. Because the NULL DACL grants full access, that user opens the process and
   uses standard thread-injection (`OpenProcess` → `VirtualAllocEx` /
   `WriteProcessMemory` → `CreateRemoteThread`) to run their payload inside it.
4. The injected code executes with the proxy's higher privileges — escalation.

!!! warning
    Historical/patched, conceptual only. The injection sequence is standard,
    documented OS behavior; the bug is purely the missing DACL. No exploit
    payload provided.

## Detection

- Host EDR/Windows telemetry: a lower-integrity process opening `vprintproxy.exe`
  with `PROCESS_VM_WRITE`/`CREATE_THREAD` rights, or a `CreateRemoteThread`
  targeting it (Sysmon Event ID 8).
- Object-ACL audit: a running `vprintproxy.exe` whose process object has a NULL
  DACL (everyone-full-access) on a vulnerable build.
- Unexpected child-process or module loads originating from `vprintproxy.exe`.

## Mitigation

- Patch to VMware Workstation 10.0.7 / 11.1.1, Player 6.0.7 / 7.1.1, and Horizon
  Client (Local Mode) 5.4.2. The fix supplies a valid DACL (replacing the NULL
  DACL) so the OS applies proper discretionary access control to the process.
- Hardening: disable the Virtual Printer device on VMs that do not need
  host-printer access, removing the `vprintproxy.exe` helper entirely.
- General defense: ensure helper/child processes are created with explicit,
  least-privilege security descriptors rather than relying on inherited or NULL
  DACLs.

## References

- [LRQA Nettitude Labs: VMware Multiple Products — Privilege Escalation (CVE-2015-3650)](https://www.lrqa.com/en/cyber-labs/vmware-multiple-products-privilege-escalation/)
- [Tenable: CVE-2015-3650](https://www.tenable.com/cve/CVE-2015-3650)
- [GitHub Advisory Database: GHSA-c3fp-4gq7-m24g (CVE-2015-3650)](https://github.com/advisories/GHSA-c3fp-4gq7-m24g)
- [MITRE: CVE-2015-3650](https://cve.mitre.org/cgi-bin/cvename.cgi?name=2015-3650)
