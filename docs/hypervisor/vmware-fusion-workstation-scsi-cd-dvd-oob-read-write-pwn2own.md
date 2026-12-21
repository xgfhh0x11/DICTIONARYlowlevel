# VMware Fusion/Workstation SCSI CD/DVD OOB read/write Pwn2Own (CVE-2023-20872)

> Missing bounds validation in the SCSI CD/DVD device emulation lets a guest read/write outside the buffer and execute code on the host.

## Mechanism

!!! note "The invariant that is crossed"
    A virtual machine programs its emulated devices through register/command
    interfaces; the hypervisor's device-emulation code must validate every
    guest-supplied length and offset before touching host memory. The boundary
    protected here is **guest → host (VMX process)**. CVE-2023-20872 is an
    out-of-bounds read *and* write in the SCSI CD/DVD device-emulation path: a
    parameter coming from the guest is used to index/size a host-side buffer
    without proper bounds checking, so a crafted SCSI request makes the emulator
    access memory past the allocation. Because that buffer lives in the host VMX
    process, the OOB write becomes a primitive for host code execution.

A precondition (per the advisory) is that the VM has a *physical* CD/DVD drive
attached and configured to use a *virtual SCSI controller* — that is the path
that reaches the vulnerable emulation.

## Walkthrough

High-level, drawn from VMSA-2023-0008 and Pwn2Own 2023 reporting (STAR Labs):

1. Configure/abuse a VM with a physical CD/DVD device on a virtual SCSI
   controller (the reachable configuration).
2. From the guest, issue SCSI CD/DVD commands whose length/offset fields drive
   the emulator's buffer indexing.
3. Crafted values push the emulator's access out of bounds — an OOB read leaks
   host data and the OOB write corrupts adjacent host (VMX) memory.
4. Combined, these give the attacker control flow / code execution in the host
   VMX process (a guest-to-host escape).

Specific commands, offsets, and the exploitation chain are intentionally omitted.

## Detection

- `vmware.log` for the VM showing VMX crashes/aborts or device-emulation
  assertions around SCSI/CD-ROM handling.
- Host crash dumps of the `vmware-vmx` process correlated with unusual SCSI
  command sequences to a CD/DVD device.
- EDR on the host flagging anomalous child processes spawned from `vmware-vmx`.
- Inventory monitoring for VMs configured with a physical optical drive on a
  virtual SCSI controller (rare; high-signal).

## Mitigation

- Patch to VMware Workstation 17.0.2 / Fusion 13.0.2 (VMSA-2023-0008).
- Workaround per advisory: remove the CD/DVD device from the VM, or configure
  the VM **not** to use a virtual SCSI controller for it.
- General hardening: do not attach physical host devices to untrusted guests;
  minimize emulated device surface.

## References

- [VMSA-2023-0008 (Broadcom advisory)](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/23670)
- [Tenable: CVE-2023-20872](https://www.tenable.com/cve/CVE-2023-20872)
- [The Hacker News: VMware critical patches for Workstation and Fusion](https://thehackernews.com/2023/04/vmware-releases-critical-patches-for.html)
