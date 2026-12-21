# VMCB (Virtual Machine Control Block) manipulation

> Editing the fields of the AMD-V (SVM) VMCB — the 4 KB page given to VMRUN that holds a guest's control area and state-save area — to configure intercepts and guest state, or, given VMX-root-equivalent (host SVM) execution, to weaken the guest/host boundary.

## Mechanism

!!! note
    On AMD SVM the VMCB is a page-aligned structure with two parts: the **control
    area** (intercept vectors, TSC offset, exit code / EXITINFO1/2, guest ASID,
    nested-paging control) and the **state-save area** (guest segment, control,
    and general registers). `VMRUN` takes the VMCB physical address, first saves
    host state to the region named by the `VM_HSAVE_PA` MSR, loads guest state from
    the VMCB, and runs the guest until a `#VMEXIT`, at which point the processor
    fills the exit code and info fields. Unlike Intel's VMREAD/VMWRITE, the VMCB is
    a plain memory structure the host edits directly. The isolation invariant is
    that only trusted host SVM code writes the VMCB, and that the intercept vectors
    it sets keep sensitive guest operations trapping to the host. **Bug class:** an
    attacker who reaches host SVM execution (via a hypervisor bug) can clear
    intercept bits, alter the nested-paging (NPT) CR3, or corrupt guest/host state
    fields — converting a host memory bug into control of the boundary. In nested
    SVM, mishandling of guest-provided VMCB12 fields by L0 is the same hazard.

Intel counterpart of this primitive is [VMCS manipulation](vmcs-manipulation.md);
caching of VMCB fields across VMRUN is governed by
[VMCB clean bits](vmcb-clean-bits.md).

## Walkthrough

Illustrative host-side VMCB setup (conceptual, from the AMD SVM/Pacifica manual):

```c
/* host SVM code preparing a guest before VMRUN */
vmcb->control.intercept |= (1ULL << INTERCEPT_VMMCALL); /* trap guest VMMCALL */
vmcb->control.nested_cr3 = npt_pml4_phys;               /* nested paging root  */
vmcb->save.rip           = guest_entry;
vmcb->save.cs.selector   = 0x08;
wrmsrl(MSR_VM_HSAVE_PA, host_save_area_phys);
asm volatile("vmrun" :: "a"(vmcb_phys));                /* runs until #VMEXIT */
/* on return: vmcb->control.exit_code, exit_info_1/2 describe the exit */
```

Expected: the guest runs; a VMMCALL or other intercepted event returns control with
`exit_code` set so the host can emulate it. Clearing an intercept bit here would let
the guest perform that operation without a trap.

!!! warning
    VMCB edits require host SVM (ring-0) privilege. Conceptual entry — no chain to
    reach host SVM execution is provided.

## Detection

- Host self-integrity: verify intercept vectors and NPT CR3 in each VMCB before
  VMRUN; detect cleared intercepts that should be set.
- Nested SVM: audit fields copied from a guest VMCB into the real VMCB.

## Mitigation

- Keep host SVM code minimal and memory-safe.
- Re-validate guest-controlled VMCB12 fields in nested-SVM emulation before use
  (a class of KVM nSVM bugs stems from trusting them).
- Use [VMCB clean bits](vmcb-clean-bits.md) correctly so stale cached state cannot
  silently diverge from the VMCB.

## References

- [AMD64 Architecture / Secure Virtual Machine Architecture Reference Manual (Pacifica)](https://www.0x04.net/doc/amd/33047.pdf)
- [Back Engineering: AMD-V Hypervisor Development — VMCB and VMRUN](https://blog.back.engineering/04/08/2022/)
