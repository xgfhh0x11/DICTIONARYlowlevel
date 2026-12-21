# VM-exit handler interception

> The hypervisor's central dispatch loop: on every VM-exit the CPU stores an *exit reason*, and the handler switches on it to emulate the trapped instruction/event before resuming the guest — the choke point where all guest→host interception lives.

## Mechanism

!!! note
    When a guest performs an action the VMCS/VMCB marks as intercepted (e.g. `CPUID`,
    `RDMSR`/`WRMSR`, `MOV CR`, `IN`/`OUT`, `VMCALL`, EPT violation, exception), the CPU
    performs a **VM-exit**: it saves guest state to the control structure, loads host
    state, and resumes the hypervisor at its host RIP. The invariant: the hardware
    hands the hypervisor a single **exit reason** field plus qualification/exit
    info, and the hypervisor must *fully* emulate the effect and advance guest RIP
    before `VMRESUME`/`VMLAUNCH`. This dispatch is where every interception decision is
    made; correctness here is the isolation boundary — a mishandled exit (wrong RIP
    advance, missing bounds check on exit qualification, emulation bug) is exactly the
    class that becomes a guest-to-host escape.

## Walkthrough

Public reference: `wbenny/hvpp`'s handler design. Conceptual structure:

1. **Configure intercepts** in the VMCS/VMCB execution controls and bitmaps (MSR
   bitmap, I/O bitmap, exception bitmap) to choose which events exit.
2. **Dispatch on exit reason.** hvpp uses a `vmexit_handler` base with
   implementations like `vmexit_passthrough_handler`; the handler reads the exit
   reason and routes to per-reason routines:
   ```
   switch (exit_reason) {
     case CPUID:        emulate_cpuid();        break;
     case MSR_READ:     emulate_rdmsr();        break;
     case MSR_WRITE:    emulate_wrmsr();        break;
     case CR_ACCESS:    emulate_mov_cr();       break;
     case IO_INSTR:     emulate_io();           break;
     case VMCALL:       handle_hypercall();     break;
     case EPT_VIOLATION:handle_ept_violation(); break;
     ...
   }
   ```
3. **Emulate + advance RIP** by the trapped instruction length, then `VMRESUME`.
4. A `vmexit_handler::setup()` hook lets code initialize/modify the VMCS before the
   first launch.

Expected observable: each intercepted instruction now costs a VM-exit round-trip
(hundreds–thousands of cycles) instead of executing natively.

!!! warning
    Dual-use: this is the backbone of every VMM — legitimate (KVM/hvpp) and malicious
    (Blue Pill). Emulation bugs in handlers are a primary escape surface.

## Detection

- Timing: the per-exit cost is observable from the guest — see
  [VM-exit latency fingerprinting](vm-exit-latency-fingerprinting.md).
- Fuzzing/audit: the dispatch + per-reason emulators are the target of
  [VM-exit injection fuzzing](vm-exit-injection-fuzzing.md) and
  [hypercall fuzzing](hypercall-fuzzing.md) to find mishandled exits.

## Mitigation

- Keep the hypervisor patched; minimize intercepts (smaller handler surface) and
  validate every guest-controlled field (exit qualification, GPA, port/width) before
  acting.
- Sandbox/deprivilege any user-space device-emulation reached from exits (sVirt,
  seccomp) so an emulation bug is contained.
- Fuzz the dispatch continuously; treat each exit-reason path as untrusted input.

## References

- wbenny/hvpp — VM-exit handler architecture (README): https://github.com/wbenny/hvpp/blob/master/README.md
