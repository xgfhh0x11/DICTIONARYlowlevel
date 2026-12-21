# Instruction emulation hyper-breakpoint

> A hyper-breakpoint variant that, instead of restoring and re-running the patched instruction in the guest, decodes and *emulates* the original instruction inside the hypervisor — so the guest's memory is never un-patched and the breakpoint never has to be re-armed.

## Mechanism

!!! note
    A hyper-breakpoint places an `int3` (`0xCC`) byte over the first byte of a
    target instruction; executing it raises a `#BP` exception that the hypervisor
    intercepts (an exception-bitmap VM-exit). The problem is *continuation*: the
    original instruction's first byte is gone, so the CPU cannot simply resume.
    The **instruction-emulation** variant solves this without touching guest memory:
    the hypervisor reads the saved original byte(s), decodes the full original
    instruction, and executes its effect against guest state (registers, flags,
    memory) in software, then advances guest RIP past it. Because the `0xCC` is
    never removed, there is no window in which the trap is disarmed and no need to
    re-inject it — contrast [instruction repair](instruction-repair-hyper-breakpoint.md),
    which restores the byte and single-steps via the Monitor Trap Flag.

This trades a memory-write + single-step round trip (one extra VM-exit) for the
cost of a software instruction decoder/emulator in the host.

## Walkthrough

Conceptual flow (from the hyper-breakpoint variant comparison literature):

1. **Arm.** Save the original byte at the target address and write `0xCC` over it.
2. **Trap.** Guest executes the byte; `#BP` causes a VM-exit. Handler matches the
   faulting RIP to a registered hyper-breakpoint and runs the callback.
3. **Emulate instead of repair.** Rather than writing the original byte back, the
   handler:

   ```text
   orig = saved_original_bytes(rip)      // bytes hidden by the 0xCC
   insn = decode(orig)                   // length + semantics
   emulate(insn, &guest_state)           // apply effect to regs/flags/mem
   guest_rip += insn.length              // step over the original instruction
   ```

   The `0xCC` remains in guest memory the entire time.
4. **Resume.** VM-entry returns directly to the next instruction. The trap is still
   armed for the next hit — no re-injection step.

!!! warning
    Correctness hinges on a *complete and faithful* emulator. Any instruction the
    decoder doesn't model, or any side effect it gets wrong (segmentation, faults,
    atomicity of locked ops, FPU/SSE state), corrupts the guest. This is the
    central tradeoff versus repair/EPT-switch variants, which always run the real
    instruction on real silicon. Engines that prefer correctness (e.g. DRAKVUF)
    deliberately *avoid* emulation and use SLAT view switching instead.

Expected observable: each breakpoint hit produces a single `#BP` VM-exit with no
follow-up Monitor-Trap-Flag exit and no transient un-patching of the page.

## Detection

- The `0xCC` is permanently present in the executable bytes, so a guest that can
  *read* the patched address (when no read-side stealth like
  [EPT split](ept-split.md) is layered on) sees the breakpoint directly — a
  self-checksum detects it.
- Behavioral timing differs from native because every hit incurs an emulation pass.

## Mitigation

- Layer SLAT/altp2m read-side stealth so reads of the patched page see clean bytes
  while the `0xCC` only ever executes.
- Where emulator fidelity is in doubt, prefer
  [instruction repair](instruction-repair-hyper-breakpoint.md) or an
  [EPT-switch single-step](ept-switch-single-step.md), which execute the genuine
  instruction.

## References

- "EPT Switching vs. Instruction Repair vs. Instruction Emulation: A Performance Comparison of Hyper-Breakpoint Variants" (MDPI Engineering 2025) — <https://www.mdpi.com/2673-4117/6/10/278>
- "Benchmarking Hyper-Breakpoints for Efficient Virtual Machine Introspection" (MDPI Electronics 2025) — <https://www.mdpi.com/2079-9292/14/3/534>
