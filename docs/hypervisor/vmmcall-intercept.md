# VMMCALL intercept (AMD hypercall trap)

> Configuring AMD-V to intercept the guest `VMMCALL` instruction (INTERCEPT_VMMCALL) so each guest hypercall traps to the host with exit code VMEXIT_VMMCALL — the AMD hypercall ABI primitive, and, when (mis)used, a guest-reachable VMM entry point / backdoor channel.

## Mechanism

!!! note
    `VMMCALL` is AMD's dedicated guest→host call instruction. By itself it triggers
    a `#VMEXIT` **only if the host intercepts it**: the host sets the
    `INTERCEPT_VMMCALL` bit in the VMCB control area's intercept vector, after
    which a guest `VMMCALL` exits with `exit_code == VMEXIT_VMMCALL`, letting the
    host read the guest registers as hypercall arguments and service the request.
    **If `VMMCALL` is *not* intercepted, executing it raises #UD in the guest**
    (per the AMD APM) — there is no implicit hypercall. The invariant: the host's
    VMMCALL handler is an attacker-reachable parser of guest-controlled register
    arguments, so it must validate them exactly like any syscall handler. **Bug
    class:** a hypervisor that exposes a powerful VMMCALL (e.g. a debug/"backdoor"
    hypercall that reads/writes host memory or dispatches by an unchecked index) or
    that mis-routes the exit in nested SVM creates a guest→host attack surface;
    recent KVM nested-SVM work hardened how L0 routes an L2 VMMCALL that L1 did not
    intercept.

AMD counterpart of Intel's VMCALL exit; configured through
[VMCB manipulation](vmcb-manipulation.md). Compare the inline-hook abuse in
[VMCALL inline hook](vmcall-inline-hook.md).

## Walkthrough

Conceptual host + guest sides (from the AMD SVM manual and KVM hypercall analysis):

Host enables the intercept (VMCB):
```c
vmcb->control.intercept |= (1ULL << INTERCEPT_VMMCALL);
vmcb->control.clean    &= ~CLEAN_INTERCEPTS;   /* see VMCB clean bits */
```

Guest makes a hypercall:
```asm
mov   rax, HCALL_NR        ; hypercall number (ABI-defined)
mov   rbx, arg0
vmmcall                    ; -> #VMEXIT, exit_code = VMEXIT_VMMCALL
```

Host VMEXIT handler:
```c
case VMEXIT_VMMCALL:
    nr = vmcb->save.rax;            /* attacker-controlled */
    if (nr >= HCALL_MAX) { inject_ud(); break; }   /* must validate */
    dispatch[nr](guest_regs);       /* validate every arg inside */
    vmcb->save.rip += 3;            /* skip the 3-byte VMMCALL */
```

Expected: a valid hypercall is serviced and the guest resumes after VMMCALL; an
out-of-range/unintercepted case yields #UD rather than silent host action.

!!! warning
    Conceptual. The risk is design-level: do not ship guest-reachable VMMCALLs that
    grant host memory access or dispatch on unchecked indices.

## Detection

- Host: log VMEXIT_VMMCALL with the hypercall number; alert on undefined/abusive
  numbers or arguments pointing at host ranges.
- Nested SVM: detect L2 VMMCALL exits that L1 did not intercept being mis-handled.

## Mitigation

- Validate the hypercall number and every argument; default to injecting #UD for
  unknown calls (matching the architectural no-intercept behavior).
- Do not expose debug/backdoor hypercalls in production builds.
- Keep the VMMCALL clean bit in sync (see [VMCB clean bits](vmcb-clean-bits.md));
  in nested SVM route L2 VMMCALLs per the corrected KVM semantics.

## References

- [AMD64 / Secure Virtual Machine Architecture Reference Manual — VMMCALL & intercepts](https://www.0x04.net/doc/amd/33047.pdf)
- [A Deep Dive in KVM Hypercall (VMMCALL/VMCALL handling)](https://tianrenz2.github.io/KvmHypercall/)
