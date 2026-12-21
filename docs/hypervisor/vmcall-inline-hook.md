# VMCALL inline hook (VM-exit trigger gadget)

> Placing a `VMCALL` instruction inline at a hooked location so executing it forces a VM-exit into the hypervisor, which services the hook and resumes — a hypervisor-mediated inline hook whose redirect happens in VMX root, not in guest memory.

## Mechanism

!!! note
    `VMCALL` (Intel) / `VMMCALL` (AMD) is the guest's call-into-hypervisor instruction:
    executing it causes a **VM-exit with reason VMCALL (18)**. An inline hook normally
    overwrites bytes with a `jmp`, which is visible to in-guest integrity checks. A
    VMCALL inline hook instead arranges that reaching the hooked address executes a
    `VMCALL`, transferring control to the hypervisor's exit handler. The invariant:
    the redirect target and the hook logic live **outside** guest-virtual memory (in
    the hypervisor), and the trapping byte can itself be hidden behind EPT (an
    execute-only shadow page that shows original bytes on read), so the hook is both
    powerful (full host context) and stealthy. It is the trigger primitive that
    EPT-based hooking and hypervisor debuggers build on.

## Walkthrough

Public reference: HyperDbg's `!vmcall` (hypercall hooking) design. Conceptual flow:

1. **Pick the hook site** and build a trampoline. HyperDbg disassembles the original
   instruction(s) with its length-disassembler engine and creates a patched page whose
   absolute jump leads to a stub that issues `VMCALL` (or places the trapping
   instruction directly via EPT in-place patching, as in "Illusion").
2. **Trigger the exit.** When the guest reaches the site and the `VMCALL` executes, the
   CPU performs a VM-exit (`EXIT_REASON_VMCALL = 18`); the hypervisor's
   [VM-exit handler](vm-exit-handler-interception.md) dispatches to the hook routine
   (read/modify guest state, log, redirect).
3. **Resume safely.** The hypervisor replays the original instruction — often by
   restoring the original bytes and **single-stepping with the Monitor Trap Flag
   (MTF)**, then re-arming the hook — so execution continues transparently.
4. **Hide it.** Combine with an execute-only EPT shadow page so guest reads of the
   site return the original (un-hooked) bytes — see
   [EPT-based stealth hooking](ept-based-stealth-hooking.md).

Expected observable: the hooked site now causes a VMCALL VM-exit each time it is
reached (a measurable per-hit exit cost).

!!! warning
    Dual-use: underlies legitimate hypervisor debuggers/EDR (HyperDbg) and stealth
    rootkits. Documented for the technique.

## Detection

- Timing: each hit incurs a VM-exit; tight timing of the hooked path reveals the cost
  ([VM-exit latency fingerprinting](vm-exit-latency-fingerprinting.md)).
- Introspection: from a higher-privilege monitor, scan executable guest pages for
  unexpected `VMCALL`/`VMMCALL` opcodes and compare read-vs-execute bytes to catch the
  EPT shadow that hides them.

## Mitigation

- Ensure VT-x/SVM is owned by a trusted hypervisor so a malicious one cannot install
  exits beneath the OS (see
  [thin hypervisor injection](thin-hypervisor-injection.md)); HVCI/VBS enforce kernel
  W^X to resist the inline patch.
- Audit EPT permission maps for execute-only kernel pages and unexpected VMCALL
  trampolines.

## References

- HyperDbg Documentation — `!vmcall` (hook hypercalls): https://docs.hyperdbg.org/commands/extension-commands/vmcall
