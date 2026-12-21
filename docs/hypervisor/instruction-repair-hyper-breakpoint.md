# Instruction repair hyper-breakpoint

> A hyper-breakpoint variant that, on each `int3` hit, restores ("repairs") the overwritten original byte in guest memory, single-steps that one instruction using the Monitor Trap Flag, then re-injects the `0xCC` to re-arm the trap.

## Mechanism

!!! note
    A hyper-breakpoint hides an `int3` (`0xCC`) over a target instruction's first
    byte; execution raises `#BP`, intercepted by the hypervisor. To *continue*
    correctly, the **instruction-repair** variant runs the genuine instruction on
    real silicon: it writes the saved original byte back, sets the **Monitor Trap
    Flag (MTF)** in the VMCS so the CPU executes exactly one instruction and then
    forces a VM-exit, and on that MTF exit re-installs the `0xCC`. Per the DRAKVUF
    literature, MTF "is the equivalent single-stepping functionality provided by
    the processor's virtualization extensions" and is transparent to the guest —
    unlike toggling the guest's own `TF` (RFLAGS trap flag), which the guest could
    observe.

The defining property is a *race window*: between the repair (byte restored) and
the re-injection, the trap is momentarily disarmed. DRAKVUF notes the
breakpoint must be re-injected "after execution of only one instruction in order to
reset the trap and not miss any future instance of the system call"; MTF
single-stepping is the only reliable way to hit that timing.

## Walkthrough

Flow per the SmartVMI/DRAKVUF breakpoint handler description:

1. **Arm.** Save original byte; write `0xCC` at the target.
2. **`#BP` exit.** Guest hits the breakpoint; hypervisor matches RIP and runs the
   registered callback.
3. **Repair + single-step.** The handler "instructs the hypervisor to restore the
   original instruction and to enable single-stepping":

   ```text
   write_guest_byte(rip, saved_original_byte(rip));  // un-patch ("repair")
   set_vmcs_mtf();                                    // Monitor Trap Flag = 1
   vm_entry();                                        // run exactly ONE instruction
   ```

4. **MTF exit → re-inject.** The single step completes and triggers an MTF
   VM-exit. The handler now knows one instruction ran and it is safe to re-arm:

   ```text
   on_mtf_exit:
       write_guest_byte(target, 0xCC);  // re-inject the breakpoint
       clear_vmcs_mtf();                // MTF = 0
       vm_entry();                      // resume normally
   ```

!!! warning
    During steps 3–4 the original byte is live in guest memory. A second vCPU
    executing the same address in that window slips past the trap. Engines guard
    this with altp2m view switching or per-vCPU page copies; naive single-page
    repair on SMP guests can miss events.

Expected observable: each hit produces a *pair* of exits — a `#BP` exit followed by
an MTF exit — and a brief interval in which the page holds the original byte rather
than `0xCC`.

## Detection

- The momentary un-patching plus the doubled exit per hit is a timing fingerprint:
  hit instructions cost two VM-exits and a memory round-trip versus native.
- If no read-side stealth is layered, a guest reading the address between hits sees
  `0xCC`; a self-checksum detects it. DRAKVUF mitigates by *not* relying on repair
  alone and using SLAT view switching so reads see the clean page.

## Mitigation

- Combine repair with [altp2m](altp2m-views.md) / [EPT split](ept-split.md) so the
  re-armed `0xCC` is invisible to guest reads.
- On SMP guests, serialize or per-vCPU the repair window, or prefer an
  [EPT-switch single-step](ept-switch-single-step.md) that swaps the whole vCPU to a
  clean view rather than editing shared bytes.

## References

- "EPT Switching vs. Instruction Repair vs. Instruction Emulation: A Performance Comparison of Hyper-Breakpoint Variants" (MDPI Engineering 2025) — <https://www.mdpi.com/2673-4117/6/10/278>
- "Scalability, Fidelity and Stealth in the DRAKVUF Dynamic Malware Analysis System" (Lengyel et al.) — <https://www.semanticscholar.org/paper/Scalability,-fidelity-and-stealth-in-the-DRAKVUF-Lengyel-Maresca/5ac89c685bbedd673ddce73b55e54803c328bec8>
