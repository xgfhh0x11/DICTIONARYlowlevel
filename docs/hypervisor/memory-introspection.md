# Memory introspection (external guest RAM read/write)

> Reading and writing a running VM's RAM from outside the guest — from the hypervisor or a privileged sibling VM — by mapping guest-physical pages through the host and walking the guest's page tables, with no in-guest agent.

## Mechanism

!!! note
    Because the hypervisor owns the guest's physical memory and its second-level
    address translation ([nested EPT](nested-ept.md) / NPT / SLAT), it can map any
    guest-physical frame into a monitor and read or write it directly. Virtual
    Machine Introspection (VMI) builds on this: to resolve a guest *virtual* address
    the monitor reads the guest's `CR3`, then **software-walks the guest page tables**
    page by page (each level itself fetched through SLAT) to obtain the
    guest-physical address, and finally the host-physical page backing it. Writes
    reverse the path: walk to the target GPA and update the host-physical page the
    SLAT points at.

    The invariant being *intentionally* leveraged is that guest memory is fully
    visible/mutable to the layer below it — there is no architectural confidentiality
    of guest RAM from the hypervisor. The hard part is the **semantic gap**:
    raw bytes must be interpreted with knowledge of the guest OS layout (offsets,
    symbols) to mean anything. Tools like LibVMI provide primitives keyed by physical
    address, virtual address, or kernel symbol, and can register memory *events*
    (read/write/execute notifications) where the hypervisor supports them.

## Walkthrough

Public reference: LibVMI. Conceptual usage (read a kernel symbol from a live VM):

1. Initialise introspection against a Xen/KVM domain by name; LibVMI learns the
   guest OS layout (e.g. from a config / Rekall profile).
2. Read by symbol — LibVMI resolves the symbol to a virtual address, reads the
   guest `CR3`, walks the page tables through SLAT, and returns the bytes:
   ```c
   vmi_init_complete(&vmi, name, ...);
   vmi_read_64_va(vmi, vmi_translate_ksym2v(vmi, "init_task"), 0, &val);
   ```
3. Write similarly resolves to a GPA and updates the host-physical page.
4. Optionally register a memory event (Xen) to be notified on access to a region —
   e.g. trap writes to a kernel structure.

Expected observable: the monitor reads/writes live guest memory with **no process,
driver, or footprint inside the guest**.

!!! warning
    Reading is stealthy; *writing* live kernel memory races the guest CPUs and can
    corrupt state. Page-table walks can also hit non-resident pages — see
    [page-fault injection into guest](page-fault-injection-into-guest.md) to force
    swapped-out pages in.

## Detection

- From inside the guest this is largely invisible (the point of VMI). Detection is
  indirect: introspection that *writes* or that pauses the VM can perturb timing,
  and event-based traps add VM-exit latency a guest may measure (see
  [NPT-hook detection via single-step redirection](npt-hook-detection-via-single-step-redirection.md)).

## Mitigation

- Memory introspection is a *capability of the layer below the guest*; a guest
  cannot revoke it. Defensively it is used for security monitoring (DRAKVUF, HVMI).
- Confidential-computing technologies (memory encryption such as SEV/TDX) are the
  countermeasure when guest RAM must be opaque to the hypervisor — they remove the
  plaintext-RAM assumption this technique relies on.

## References

- LibVMI — "Simplified Virtual Machine Introspection." https://github.com/libvmi/libvmi
- Bryan D. Payne — "An Introduction to Virtual Machine Introspection Using LibVMI."
  https://www.acsac.org/2014/workshops/mmf/Bryan-Payne-An%20Introduction%20to%20Virtual%20Machione%20Introspection%20Using%20LibVMI.pdf
