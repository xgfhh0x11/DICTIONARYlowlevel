# W^X / kernel DEP

> Memory is either writable or executable, never both — extended into kernel space so corrupted kernel data cannot become injected kernel code.

## Mechanism

!!! note "The invariant"
    W^X ("write XOR execute") enforces that no memory page is simultaneously
    writable and executable. In the kernel this is **kernel DEP**: the stack,
    heap, and all data segments are mapped non-executable via the CPU's
    **NX/XD bit** (x86) or **XN** (ARM) in the page tables. The security boundary
    is the classic code-injection path: an attacker who gains a kernel write
    primitive can corrupt *data*, but cannot turn that data into *executable
    instructions*, because the page that holds it carries no execute permission.

Two adjacent invariants reinforce W^X in the kernel:

- **SMEP** (Supervisor Mode Execution Prevention) / ARM **PXN**: the kernel
  cannot fetch instructions from user-mode pages, closing the "ret2user" hole
  where ring-0 jumps to attacker-controlled userland code.
- **SMAP** / ARM **PAN**: the kernel cannot casually read/write user pages,
  blunting data-pointer redirection into userland.

Because injecting and running new code is blocked, W^X/DEP pushes attackers
toward **code-reuse** (ROP/JOP) — which is why W^X is typically paired with CFI,
shadow stacks, and hypervisor-enforced integrity (HVCI) that prevents the page
tables themselves from being edited to grant execute permission.

## Walkthrough

Conceptually (drawn from public OS-hardening documentation):

1. At map time, the kernel sets the NX/XN bit on every non-code mapping —
   `EFI_MEMORY_XP` for runtime data, non-executable stacks/heaps, and
   read-only `.rodata`.
2. Code pages (`.text`) are mapped read-execute, never read-write-execute.
3. An exploit that overflows a kernel buffer with shellcode and redirects
   control flow to it faults: the CPU raises a page fault on instruction fetch
   from an NX page (`kernel tried to execute NX-protected page`).

```text
   data page:  RW-   (NX set)  -> fetch here  => #PF, panic
   code page:  R-X             -> legitimate execution
```

!!! warning
    W^X is only as strong as the entity that controls the page tables. If a
    kernel write primitive can also flip a page-table permission bit (clear NX),
    the policy collapses. That is precisely why VBS/HVCI moves enforcement of
    "no page becomes executable without code-integrity approval" up to the
    hypervisor (VTL1).

??? example "Common bypass families (defensive awareness)"
    - **Code reuse (ROP/JOP/ret2libc):** chain existing executable gadgets, no
      new executable page required.
    - **Page-table manipulation:** corrupt PTEs to clear the NX bit (mitigated by
      HVCI / read-only page tables / Kernel Data Protection).
    - **ret2user:** redirect kernel execution to user code (mitigated by SMEP/PXN).

## Detection

- **Kernel fault telemetry:** bugchecks / panics referencing
  "attempted to execute NX-protected page", `ATTEMPTED_EXECUTE_OF_NOEXECUTE_MEMORY`
  (Windows bugcheck `0xFC`), or Linux `BUG: unable to handle kernel ... NX`
  oopses are strong signals of an injection attempt.
- **EDR / kernel integrity events:** blocked attempts to allocate RWX kernel
  memory or to change a kernel mapping to executable.
- **Anomaly:** kernel control flow transferring into the heap/stack range, or
  newly executable kernel pages appearing at runtime, indicates a W^X bypass
  attempt.

## Mitigation

- **Enable NX/XD in firmware and OS**; ensure no kernel allocator hands out RWX
  pages. Audit drivers that request executable+writable memory.
- **Enable SMEP/SMAP (x86) and PXN/PAN (ARM)** so the kernel cannot execute or
  blindly trust user pages.
- **Layer code-reuse defenses:** forward-edge CFI (kCFG), backward-edge
  protection (shadow stacks / CET), and pointer authentication on ARM.
- **Enforce W^X from above:** deploy VBS/HVCI so page permissions and code
  integrity are validated by the hypervisor and cannot be relaxed from a
  compromised kernel.

## References

- [W^X — Grokipedia](https://grokipedia.com/page/W%5EX)
- [Supervisor Mode Execution Protection (SMEP) — seandeaton.com](https://www.seandeaton.com/smep/)
- [Bypassing DEP/NX — Andy's Cave](https://andy.codes/blog/security-articles/2025-10-20-exploit-mitigation-dep-nx-rop.html)
