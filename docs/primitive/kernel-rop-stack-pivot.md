# Kernel ROP stack pivot

> Redirect the kernel stack pointer into attacker-controlled memory to stage a ROP chain that bypasses SMEP.

## Mechanism

!!! note "The invariant being broken"
    **SMEP** (Supervisor Mode Execution Prevention, gated by bit 20 of **CR4**) faults
    if the CPU executes an instruction from a *user-mode* page while in ring 0. This
    breaks the classic "point the kernel at my user-mode shellcode" technique. ROP
    sidesteps SMEP by executing only *existing kernel-mode code* — but ROP
    fundamentally "assumes control over the stack," because every gadget ends in `ret`,
    which pops the next gadget address off RSP. So the exploit must first make RSP
    point at an attacker-controlled buffer of gadget addresses. The **stack pivot**
    gadget (e.g. `xchg eax, esp` / `mov esp, <reg>`) is what crosses that boundary.

A representative chain then loads a CR4 value with the SMEP bit cleared
(`pop rcx; ret`), writes it back (`mov cr4, rcx; ret`), and returns into the
now-permitted user-mode payload (e.g. a token-stealing routine). Alternatively the
chain calls kernel functions directly without ever leaving ring 0.

## Walkthrough

High-level, drawn from Connor McGarr's public "Panic! At The Kernel" write-up:

1. Use a kernel memory-corruption primitive (e.g. a driver stack overflow) to
   overwrite a saved return address / control-flow target.
2. Redirect execution to a **stack-pivot gadget** so RSP points at the attacker buffer
   holding the chain.
3. Run a ROP chain built only from kernel-mode gadgets to either flip CR4.SMEP off or
   directly invoke kernel functions toward the goal.
4. Transfer to the privilege-escalation payload (e.g. token theft) once execution
   constraints are relaxed.
5. Execute a **recovery / cleanup** sequence to repair the stack and registers and
   return cleanly, avoiding a bugcheck.

!!! warning
    Stated conceptually — no exact gadget chain or offsets. Gadget addresses depend on
    the specific kernel/driver build and KASLR slide.

## Detection

- Watch for unexpected writes to **CR4** (hypervisor / HVCI / Hyper-V CR4 shadowing can
  trap or pin CR4 bits).
- Telemetry on RSP suddenly pointing outside legitimate kernel-stack bounds
  (stack-pivot detection).
- Driver crash/bugcheck patterns and pool-corruption indicators from failed attempts.
- Control-flow-integrity violations (CET shadow-stack mismatches, kCFG indirect-call
  failures).

## Mitigation

- **Pin CR4.SMEP** via hypervisor (VBS / HVCI) so software cannot clear it.
- **SMAP** (CR4 bit 21) to block data access to user pages, complicating data-only
  staging.
- **Kernel CET / shadow stacks** to validate return addresses and defeat ROP.
- **kCFG / Control Flow Guard** for indirect-call integrity; **KASLR** to make gadget
  addresses unpredictable.
- Driver hardening: stack cookies, signing, attack-surface reduction.

## References

- [Exploit Development: Panic! At The Kernel — Token Stealing Payloads Revisited on Windows 10 x64 and Bypassing SMEP (Connor McGarr)](https://connormcgarr.github.io/x64-Kernel-Shellcode-Revisited-and-SMEP-Bypass/)
