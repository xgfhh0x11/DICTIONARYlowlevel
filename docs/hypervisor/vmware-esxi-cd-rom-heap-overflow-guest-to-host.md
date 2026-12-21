# VMware ESXi CD-ROM heap overflow guest-to-host (CVE-2021-22045)

> A heap overflow in VMware's emulated CD-ROM device lets a guest, in conjunction with other issues, execute code on the hypervisor.

## Mechanism

!!! note "Bug class: heap buffer overflow in device emulation (CWE-787)"
    The VMX process emulates a CD-ROM/ATAPI device for the guest. Command and data
    handling for that device sizes a host-side heap allocation based on parameters the
    guest supplies (e.g. a transfer length or sector count). When the size used to
    **allocate** disagrees with the size used to **copy** — or a length is taken at face
    value without re-clamping — the emulator writes past the end of the heap buffer with
    guest-controlled bytes.

    The boundary crossed is **guest -> host (VMX)**. The violated invariant is **"the
    number of bytes copied into a host buffer must never exceed the buffer's allocated
    size, and every guest-supplied length must be validated against the actual
    allocation."** NVD notes the overflow alone is "in conjunction with other issues"
    sufficient to execute code on the hypervisor — i.e. it is a corruption primitive that,
    combined with an info-leak/grooming step, yields guest-to-host RCE.

## Walkthrough

??? example "High-level conceptual reproduction (from VMSA-2022-0001 / NVD)"
    Conceptual only — precondition is **access to a VM with CD-ROM device emulation**:

    1. **Attach / enable the emulated CD-ROM.** Ensure the ATAPI/CD-ROM device is present
       so its emulation path is reachable from the guest.
    2. **Drive the vulnerable command path.** Issue device commands whose length/size
       fields the emulator uses to size or fill a heap buffer.
    3. **Overflow.** Supply a length that causes the host-side copy to exceed the
       allocation, overwriting adjacent heap objects with guest-controlled data.
    4. **Chain to code execution.** Combine with heap grooming and an information leak
       ("other issues" per NVD) to corrupt a function pointer / object vtable and redirect
       host control flow, achieving execution in the VMX/hypervisor context.

    !!! warning "Catalogue altitude"
        Exact ATAPI opcodes, the overflowed structure, struct offsets, grooming layout,
        and the leak primitive used to defeat ASLR are intentionally omitted. The catalogue
        records the **primitive class** (guest-driven heap overflow in CD-ROM emulation)
        and that weaponization required additional bugs.

## Detection

- **`vmware.log` (per-VM):** VMX panics with backtraces through ATAPI/CD-ROM emulation,
  and generated `vmx-zdump.*` core dumps. A burst of VMX crashes tied to CD-ROM activity is
  high-signal.
- **ESXi `vmkernel.log` / `hostd.log`:** `vmx` world (process) terminations and restarts
  correlated to a single VM, especially one repeatedly cycling its CD-ROM device.
- **Core-dump triage:** Faulting/written address outside the expected CD-ROM transfer
  buffer, or corrupted adjacent heap-chunk metadata, indicates an OOB write rather than a
  benign device error.
- **Config drift:** Unexpected addition or repeated re-attachment of CD-ROM devices to VMs
  that have no operational need for them.

## Mitigation

!!! note "Patch"
    Apply fixes per **VMSA-2022-0001**: ESXi 6.5 (ESXi650-202110101-SG), 6.7
    (ESXi670-202111101-SG), and 7.0; Workstation 16.2.1; Fusion 12.2.1. Patching is the
    definitive remediation.

- **Remove the device:** Detach emulated CD-ROM drives from VMs that do not need them —
  this removes the reachable code path entirely (VMware's documented hardening guidance).
- **Least privilege / surface reduction:** Disable other unused emulated devices to shrink
  the guest-reachable VMX attack surface.
- **Monitor multi-tenant hosts:** Treat repeated VMX core dumps on CD-ROM paths as a
  security event and isolate the offending VM.

## References

- [NVD: CVE-2021-22045](https://nvd.nist.gov/vuln/detail/CVE-2021-22045)
- [VMware Security Advisory VMSA-2022-0001](https://www.vmware.com/security/advisories/VMSA-2022-0001.html)
- [CWE-787: Out-of-bounds Write](https://cwe.mitre.org/data/definitions/787.html)
