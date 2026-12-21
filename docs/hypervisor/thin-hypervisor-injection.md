# Thin hypervisor injection (Blue Pill on-the-fly virtualization)

> Inserting a minimal hypervisor *beneath* a live, running OS — without a reboot — by enabling hardware virtualization (AMD SVM / Intel VT-x) and demoting the current OS into a guest, the core of the "Blue Pill" virtualization rootkit.

## Mechanism

!!! note
    Hardware virtualization can be turned on at runtime from kernel privilege: a
    driver enables SVM/VT-x, builds a control structure (AMD **VMCB** / Intel
    **VMCS**) whose *guest state* is **the current CPU context**, and then executes
    `VMRUN` (SVM) or `VMLAUNCH` (VT-x). The just-running OS continues at the next
    instruction, but now as a **guest** under the thin hypervisor. The invariant
    abused: the demotion is transparent because the guest's registers, CR3, GDT/IDT,
    and RIP are carried into the control block, and SVM/VT-x (unlike older VM
    rootkits) removes the trivially-detectable sensitive instructions. The hypervisor
    then sits below the OS, intercepting only what it chooses — an isolation
    *inversion*: code that was the most privileged on the machine is now subordinate to
    an even-more-privileged layer it never authorized.

## Walkthrough

Public reference: J. Rutkowska, "Introducing Blue Pill" (AMD SVM). Conceptual,
already-public outline (no working rootkit):

1. From a kernel driver, check and enable SVM (`EFER.SVME`) / VT-x (`CR4.VMXE`,
   `VMXON`).
2. Allocate and zero a control block (VMCB/VMCS). Populate its **guest** area from the
   *current* CPU state: RIP = the return point, RSP, RFLAGS, CR0/CR3/CR4, segment
   descriptors, MSRs.
3. Set the **host** state to the hypervisor's own minimal context and install a
   VM-exit handler (see [VM-exit handler interception](vm-exit-handler-interception.md)).
4. Execute `VMRUN`/`VMLAUNCH`. The OS resumes "inside" the VM at the saved RIP; from
   its point of view nothing changed and there was no reboot.
5. The hypervisor intercepts only chosen events (specific MSRs, CPUID, `VMCALL`),
   keeping overhead and footprint minimal ("thin").

Expected observable: virtualization becomes *active* with no reboot — CPUID
hypervisor-present bit may flip, and VM-exits now occur for intercepted events that
ran natively moments before.

!!! warning
    Dual-use: the exact same demotion underlies legitimate research/EDR hypervisors
    (e.g. hvpp) — see
    [Virtualizing an already-running OS](virtualizing-an-already-running-os.md).
    Documented conceptually; this is not a rootkit recipe.

## Detection

- Timing: post-injection, instructions that now trap show VM-exit overhead — measure
  with [VM-exit latency fingerprinting](vm-exit-latency-fingerprinting.md) and
  [red pill](red-pill.md)-style probes.
- State: a hypervisor-present transition appearing on a machine that booted bare-metal
  (see [CPUID hypervisor-present bit detection](cpuid-hypervisor-present-bit-detection.md))
  with no legitimate VMM is a strong signal.

## Mitigation

- **Measured/secure boot + boot-time VMM ownership:** if a trusted hypervisor (or
  firmware) already holds VT-x/SVM, a later attempt to `VMXON`/enable SVM from the OS
  fails — denying on-the-fly insertion.
- VBS/HVCI and IOMMU/DMA protection raise the bar for the kernel foothold needed to
  enable virtualization.
- Endpoint monitoring for EFER.SVME / CR4.VMXE transitions and VMXON from
  non-authorized drivers.

## References

- Joanna Rutkowska, "Introducing Blue Pill", The Invisible Things Blog (2006): https://blog.invisiblethings.org/2006/06/22/introducing-blue-pill.html
