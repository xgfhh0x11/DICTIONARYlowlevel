# ARM Privileged Execute Never

> Page-table attribute that makes user-mapped (EL0) pages non-executable at kernel (EL1) privilege — the AArch64 analogue of x86 SMEP / PaX KERNEXEC, blocking ret2usr.

## Mechanism

!!! note "Why it works"
    The classic kernel-exploit shortcut **ret2usr** redirects kernel control flow
    into a payload the attacker mapped in userspace, which executes with kernel
    privileges. It works only if the CPU will *fetch instructions* from a user
    page while at EL1.

    AArch64 translation descriptors carry two execute-never bits:

    - **UXN** — User (EL0) Execute Never.
    - **PXN** — Privileged Execute Never (called XN at EL3 / at EL2 with
      `HCR_EL2.E2H==0`).

    Linux maps user pages with **PXN=1, UXN=0**: userspace may execute them, but a
    privileged (EL1) instruction fetch from such a page is forbidden and takes a
    **permission fault**. A hierarchical **PXNTable** bit in an upper-level
    descriptor can force PXN on everything below it. The invariant: *the kernel
    can never execute memory that userspace can write*, so a redirected kernel PC
    pointing at a user payload faults instead of running it.

    ret2dir's authors frame the relationship directly: PXN is "equivalent to
    SMEP", and SMEP provides protection "analogous to KERNEXEC" (PaX) — three
    names for the same W-from-the-other-ring guarantee.

## Walkthrough

PXN is enforced by the MMU once the kernel sets the bit; you observe it via
config and behaviour.

**1. Confirm it is in effect.** On AArch64 Linux, PXN is used to make user pages
non-privileged-executable as part of the standard memory mapping; user mappings
carry PXN set:

```text
# user code is mapped EL0-executable, EL1-non-executable:
#   PTE: UXN=0 (EL0 may exec), PXN=1 (EL1 may NOT exec)
```

**2. Observe a ret2usr attempt fault.** A control-flow hijack that sets the
kernel PC to a userspace address (e.g. a mmapped shellcode page) triggers an EL1
instruction-fetch from a PXN=1 page → permission fault / kernel oops, rather than
executing the attacker's user-mapped code with kernel rights.

**3. Note the AArch32 caveat.** On 32-bit ARM, PXN requires LPAE mode (which
disables the legacy MMU domains); PXN as the ret2usr defense is primarily an
AArch64 mechanism.

!!! warning "Stops execution, not data abuse"
    PXN blocks *executing* user memory; it does not stop the kernel *reading or
    writing* user data — that is [PAN](arm-privileged-access-never.md)'s role.
    Data-only attacks and payloads staged in kernel-mapped memory
    (e.g. physmap) defeat PXN the same
    way ret2dir defeats SMEP.

## Mitigation

(*Residual risk / bypass.*) Like SMEP, PXN is bypassed by ret2dir / physmap
spraying (execute a kernel-mapped copy of the payload), by ROP/JOP entirely
within kernel text, and by data-only attacks that never need to execute user
pages.

## References

- Arm. *Learn the architecture — AArch64 memory model (PXN/UXN).* —
  <https://developer.arm.com/documentation/102376/latest/>
- Kemerlis, Polychronakis, Keromytis. *ret2dir: Rethinking Kernel Isolation.*
  USENIX Security 2014. — <https://cs.brown.edu/~vpk/papers/ret2dir.sec14.pdf>
