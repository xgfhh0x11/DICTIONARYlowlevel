# Virtualizing an already-running OS (host-takeover hypervisor)

> Putting an OS that is already booted under a hypervisor at runtime: a kernel driver enables VT-x/SVM and `VMLAUNCH`es with the current CPU state as the guest, so the live OS keeps running as a VM — the legitimate-research counterpart of Blue Pill.

## Mechanism

!!! note
    This is the technique (Blue Pill demotion) used by research hypervisors like
    **hvpp** ("a lightweight Intel x64/VT-x hypervisor focused primarily on
    virtualization of already running operating system"). The invariant: VT-x lets you
    enter VMX root mode (`VMXON`) from a running kernel, fill a **VMCS** whose *guest
    area* captures the current context, identity-map guest physical memory through EPT
    (so RAM looks unchanged), and `VMLAUNCH`. Execution continues at the saved RIP as a
    guest. The OS is unaware it became virtualized; the hypervisor now sees every
    configured VM-exit. Unlike a type-2 VMM that *creates* a fresh guest, here there is
    a single guest — the existing OS — so there is no device emulation and no boot.

## Walkthrough

Public reference: `wbenny/hvpp`. Conceptual flow (research VMM, not weaponized):

1. **Per-vCPU bring-up:** `vcpu_t::start()` sets up the VMXON region and VMCS via
   `vcpu_t::vmx_enter()`, then launches each logical CPU (driven by IPIs so every core
   is virtualized).
2. **Capture guest state into the VMCS:** the VMCS guest area is loaded from the
   current CPU context; a `vmexit_handler::setup()` callback lets code modify the VMCS
   before launch.
3. **Identity-map memory with EPT:** hvpp identity-maps guest physical memory (2 MB
   pages) so the guest sees its own RAM unchanged.
4. **Install the exit handler:** a `vmexit_handler` (e.g. `vmexit_passthrough_handler`)
   dispatches exit reasons (exceptions/NMI, `CPUID`, `RDMSR`/`WRMSR`, `MOV CR`,
   `IN`/`OUT`, `VMCALL`) — see
   [VM-exit handler interception](vm-exit-handler-interception.md).
5. **`VMLAUNCH`:** the already-running OS resumes as the guest with no reboot.

Expected observable: after load, CPUID may report a hypervisor present and the chosen
events now cause VM-exits that previously ran natively.

!!! warning
    Dual-use: identical demotion underlies the
    [thin hypervisor injection](thin-hypervisor-injection.md) rootkit. Documented for
    the technique; hvpp is a research/educational VMM.

## Detection

- Timing/state: same as Blue Pill — VM-exit overhead and a hypervisor-present
  transition on a machine that booted bare-metal
  ([VM-exit latency fingerprinting](vm-exit-latency-fingerprinting.md),
  [red pill](red-pill.md)).
- Driver telemetry: a third-party driver enabling `CR4.VMXE`/`VMXON` and issuing
  cross-core IPIs to virtualize all cores.

## Mitigation

- Own VT-x/SVM from a trusted hypervisor or firmware before the OS loads, so a later
  `VMXON` from the OS is denied (measured boot, VBS).
- HVCI / driver signing and IOMMU protections to deny the kernel foothold.
- Monitor for unexpected VMX enablement and EPT identity-map setup.

## References

- wbenny/hvpp — lightweight Intel VT-x hypervisor for virtualizing an already-running OS (README): https://github.com/wbenny/hvpp/blob/master/README.md
