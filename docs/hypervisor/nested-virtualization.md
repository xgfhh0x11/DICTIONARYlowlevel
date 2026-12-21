# Nested virtualization (L0/L1/L2 trap-and-emulate)

> Running a hypervisor inside a VM by having the real host (L0) trap the privileged virtualization instructions of the guest hypervisor (L1) and emulate them, so L1 can in turn run its own guest (L2) on a CPU that architecturally supports only a single level of VMX/SVM.

## Mechanism

!!! note
    x86 hardware virtualization (Intel VT-x / AMD-V) is built for *one* level: a
    root-mode hypervisor running non-root guests. There is no native second level —
    so to run a hypervisor inside a guest, L0 must **multiplex the single hardware
    virtualization layer** among L1 and all of L1's L2 guests (the "Turtles" model).

    The core trick is **trap-and-emulate**. L1 believes it owns the hardware and
    executes VMX/SVM instructions (`VMXON`, `VMPTRLD`, `VMREAD`, `VMWRITE`,
    `VMLAUNCH`/`VMRESUME`, or `VMRUN`). Those instructions VM-exit to L0. L0 keeps a
    real hardware VMCS for L1 (**VMCS01**); L1 builds a software VMCS for L2
    (**VMCS12**) that hardware never sees; and L0 merges the two into **VMCS02**, the
    real structure the CPU uses to run L2. Memory is handled the same way via
    [nested EPT](nested-ept.md) (shadow EPT02 = EPT12 ∘ EPT01). The invariant L0 must
    enforce: L1 and L2 only ever get the privileges L0 actually grants — L0
    re-validates every L1-supplied control/state field before it reaches hardware,
    because a guest hypervisor is *untrusted input*. KVM enables nested VMX by
    default since Linux v4.20.

## Walkthrough

Public reference: Turtles (OSDI 2010) and KVM nested-VMX docs. Conceptual lifecycle
of one L2 entry:

1. L1 executes `VMLAUNCH`/`VMRESUME` (Intel) or `VMRUN` (AMD) -> VM-exit to L0.
2. L0 reads L1's VMCS12 (or VMCB12), **validates** every control/guest-state field,
   and merges valid fields into VMCS02 (and builds shadow EPT02).
3. L0 runs L2 with real hardware using VMCS02.
4. On an L2 exit, L0 decides whether L1 must handle it (reflect the exit up to L1 by
   updating VMCS12) or whether L0 handles it directly.
5. Repeat; only dirty fields are re-copied for performance (the optimization
   formalised by [enlightened VMCS](enlightened-vmcs-for-nested-hyper-v.md) /
   [VMCS shadowing](vmcs-shadowing.md)).

Expected observable: L1 runs as a functioning hypervisor; its VMX/SVM instructions
silently trap to L0 instead of touching hardware directly.

!!! warning
    Every L1-supplied VMCS/VMCB field is attacker-controlled from L0's perspective.
    Skipping validation (or re-reading it after validation — a double-fetch) is the
    classic nested-virt bug class enabling
    [L2-to-L1](l2-to-l1-escape.md) and guest-to-host escapes.

## Walkthrough — enabling/observing (host)

```
# Intel: confirm nested VMX is on
cat /sys/module/kvm_intel/parameters/nested      # expect Y / 1
# AMD:
cat /sys/module/kvm_amd/parameters/nested        # expect Y / 1
```

With nesting on, an L1 guest can load `kvm_intel`/`kvm_amd` and boot its own L2.

## Detection

- L0-side: nested-virt activity is visible as VMX/SVM-instruction VM-exits from L1
  and VMCS12/VMCS02 management; abnormal rates or fields failing consistency checks
  flag a hostile L1.

## Mitigation

- Validate all L1-supplied control structures on every entry; copy once into a
  trusted buffer (no double-fetch).
- Keep the host kernel patched for nested-virt CVEs.
- Disable nesting (`kvm_intel.nested=0` / `kvm_amd.nested=0`) where it is not needed.

## References

- "The Turtles Project: Design and Implementation of Nested Virtualization" (OSDI
  2010). https://www.cs.utexas.edu/~witchel/380L/papers/benyehuda10osdi-turtles.pdf
- "Nested VMX" — KVM x86 documentation. https://docs.kernel.org/virt/kvm/x86/nested-vmx.html
