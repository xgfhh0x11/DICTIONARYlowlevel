# L2-to-L1 escape (nested KVM guest escape)

> Breaking out of a doubly-nested guest (L2) into the guest hypervisor (L1) by abusing a bug in L1's nested-virtualization emulation — the VMREAD/VMWRITE/VMCS12 handling that L1 (running under L0) performs on behalf of its L2 guest.

## Mechanism

!!! note
    In [nested virtualization](nested-virtualization.md) the levels are L0 (real
    host), L1 (guest hypervisor), and L2 (L1's guest). L1 cannot touch real hardware
    VMX state, so when L2 executes VMX instructions, **L1 emulates them in software**
    against a `vmcs12` structure that L1 allocates in *its own* kernel memory
    (the [VMCS shadowing](vmcs-shadowing.md) / VMCS12 model). L0 only ensures L1's
    emulation runs; it does not police the *internal correctness* of L1's emulation.

    That makes L1's nested-virt emulation handlers (`handle_vmread`,
    `handle_vmwrite`, VMCS field copy logic, nested EPT setup) a privileged parser of
    L2-controlled input. A memory-safety bug there — an unchecked VMCS field offset,
    an OOB read/write relative to the `vmcs12` allocation, a type/length confusion —
    gives L2 a read/write primitive **into L1's kernel heap**. The broken invariant
    is that L2 should only ever see the virtual machine L1 built for it; instead L2
    reaches L1 kernel memory. From an OOB R/W in L1 the attacker locates and hijacks
    an L1 kernel function pointer (e.g. a workqueue callback) to execute code as L1.

## Walkthrough

Public reference: corCTF 2024 "Trojan Turtles" (an intentionally-backdoored KVM
illustrating the *primitive*; the bug class generalises to real nested-VMX
emulation flaws). Conceptual path, abstracted from the writeup:

1. In L2, initialise nested VMX state so L1's emulation handlers run:
   ```
   vmxon ; vmptrld   # cause L1 to emulate against its vmcs12
   ```
2. Drive the vulnerable handler with attacker-chosen inputs. In the Trojan Turtles
   demo the trigger is a magic value plus an attacker offset carried in debug
   registers:
   ```
   dr0 = 0x1337babe        # arm the OOB path
   dr1 = offset            # index relative to the vmcs12 allocation
   vmread/vmwrite ...      # L1 reads/writes *(((u64*)vmcs12)+offset)
   ```
   In a *real* CVE the same effect comes from an unvalidated VMCS field
   encoding/offset rather than a planted backdoor.
3. Use the resulting OOB read to leak L1 kernel pointers, then the OOB write to
   overwrite an L1 function pointer (the writeup targets
   `kvm->arch.kvmclock_update_work.work.func`).
4. When L1 invokes that callback, control transfers to attacker code at L1
   privilege — escape from L2 to L1.

!!! warning
    Use only against systems you are authorized to test. This describes the
    *conceptual* primitive (OOB in nested-virt emulation -> L1 codeexec); it is not
    a drop-in exploit and depends on the specific L1 kernel and bug.

## Detection

- L1-side: validate every L2-supplied VMCS field encoding/offset before use; a
  vmread/vmwrite emulation that indexes outside the `vmcs12` page is the tell.
- Host/L0: nested guests triggering crashes in L1's KVM emulation, or L1 kernel
  oopses correlated with L2 VMX activity.

## Mitigation

- Keep L1's kernel patched: nested-VMX/SVM emulation OOB and double-fetch fixes
  (see [nested_svm_vmrun host MSR control](kvm-nested-svm-nested-svm-vmrun-host-msr-control.md)).
- Strictly bounds-check VMCS field offsets and copy guest VMCS state once into a
  validated buffer.
- Disable nested virtualization where it is not required to remove the attack
  surface entirely.

## References

- Will's Root — "corCTF 2024 - Trojan Turtles: A KVM Escape Exploit from the L2
  Guest to the L1 Hypervisor." https://www.willsroot.io/2024/08/trojan-turtles.html
- "The Turtles Project: Design and Implementation of Nested Virtualization" (OSDI
  2010). https://www.cs.utexas.edu/~witchel/380L/papers/benyehuda10osdi-turtles.pdf
