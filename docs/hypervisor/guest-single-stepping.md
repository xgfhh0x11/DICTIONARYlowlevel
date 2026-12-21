# Guest single-stepping (Monitor Trap Flag stepping)

> Step a guest vCPU one instruction at a time from outside the VM by arming the Intel VT-x Monitor Trap Flag (MTF), which forces a VM-exit on each instruction boundary — the introspection primitive used to "step over" a temporarily restored instruction.

## Mechanism

!!! note "Why it works"
    On a bare-metal CPU, single-stepping is driven by `RFLAGS.TF` (the trap
    flag): after each instruction the CPU delivers a `#DB` debug exception, which
    *whatever runs on the CPU* (kernel/debugger) must handle. That mechanism is
    **guest-visible** — the guest can read `TF`, hook `#DB`, and notice it is
    being stepped.

    Intel VT-x provides an out-of-band equivalent: the **Monitor Trap Flag
    (MTF)**, a processor-based VM-execution control living in the VMCS. When the
    monitor-trap-flag VM-execution control is set, the guest triggers a **VM-exit
    after (essentially) every guest instruction**, delivering control to the
    hypervisor (VMX root) instead of to in-guest code. The single step is
    therefore invisible to the guest: no flag in `RFLAGS` changes, no `#DB` is
    injected, and the guest's own debug state is untouched.

    The canonical introspection use is "step over a restored instruction." A
    monitor traps execution of a page via EPT (an EPT violation), then needs to
    let the guest run **exactly one** instruction with the original permission/
    bytes in place before re-arming the trap. The sequence is:

    1. EPT violation on the protected page → VM-exit to the hypervisor.
    2. Temporarily relax the EPT entry (e.g. restore execute/write) so the one
       real instruction can run.
    3. Set MTF so the very next instruction causes a VM-exit.
    4. VM-entry; the guest runs **one** instruction; an MTF VM-exit fires.
    5. Re-apply the restrictive EPT permission and clear MTF.

    This "trap → relax → MTF-step → re-protect" loop is the backbone of
    EPT-backed stealth hooks and hyper-breakpoints.

## Walkthrough

!!! warning "Requires VMX root / a hypervisor you control"
    MTF is only meaningful from inside a VMM. The control bit and exit reason
    below come from the Intel SDM Vol. 3C VMX chapters; the EPT + MTF loop is the
    pattern documented in public VT-x introspection write-ups.

**1. Enable the control.** MTF is bit 27 ("monitor trap flag") of the
*primary processor-based VM-execution controls* field in the VMCS. The
hypervisor sets it before VM-entry to begin stepping and clears it to stop.

```text
VMCS primary proc-based exec controls |= (1 << 27)   ; arm MTF
... VM-entry ...
; guest runs one instruction
... VM-exit, basic exit reason = 37 (MONITOR TRAP FLAG) ...
VMCS primary proc-based exec controls &= ~(1 << 27)  ; disarm MTF
```

When the resulting VM-exit occurs, the VMCS **VM-exit reason** field reports
basic exit reason **37 ("Monitor Trap Flag")**, signalling the step completed at
an instruction boundary.

**2. The EPT step-over loop** (pseudo-code from the introspection pattern):

```c
on_ept_violation(gpa) {
    relax_ept_perms(gpa);          // restore X (or W) for one instruction
    set_mtf();                     // arm bit 27 in proc-based ctls
    // VM-entry happens on return
}

on_mtf_vmexit() {                  // basic exit reason 37
    restrict_ept_perms(gpa);       // re-protect the page
    clear_mtf();                   // disarm bit 27
    // VM-entry; guest continues normally
}
```

??? example "Observable trace from a stepping monitor"
    ```text
    [vmexit] reason=EPT_VIOLATION gpa=0x1f4a0 acc=exec
    [step]   relax X on gpa, arm MTF, VM-entry
    [vmexit] reason=37 MONITOR_TRAP_FLAG  rip=0x...   (one insn executed)
    [step]   re-protect gpa (--X removed), clear MTF, VM-entry
    guest:   no TF set, no #DB observed -> stepping is invisible in-guest
    ```

Note the boundary caveat the SDM calls out: MTF interacts with event delivery —
if VM-entry injects a vectored event, or a fault/exception is delivered, the MTF
exit is taken at the appropriate instruction boundary *after* that delivery, so a
correct stepper must account for injected interrupts and exceptions, not assume a
clean one-exit-per-source-line model.

## Detection

- **In-guest:** because MTF does not touch `RFLAGS.TF` or inject `#DB`, the
  classic `pushf`/`TF` self-checks fail to see it. The residual signal is
  **timing**: each stepped instruction incurs a full VM-exit/entry round trip, so
  code that times a tight known loop can observe the multi-order-of-magnitude
  slowdown while being stepped.
- **From the host:** a flood of basic-exit-reason-37 events interleaved with EPT
  violations on the same GPA is an unambiguous signature of MTF stepping in
  hypervisor telemetry.

## Mitigation

- **Guest-side:** rely on timing-based liveness/attestation rather than trap-flag
  probes; an MTF stepper cannot hide the per-instruction exit latency from a
  carefully calibrated timer.
- **Host-side:** treat MTF as a privileged debug facility — restrict which
  components/domains may arm it, and rate-limit or alert on sustained MTF exit
  storms, since legitimate stepping is brief and targeted.

## References

- Intel® 64 and IA-32 Architectures Software Developer's Manual, Vol. 3C (VMX: Monitor Trap Flag, VM-execution controls, exit reasons) — <https://cdrdv2-public.intel.com/812396/326019-sdm-vol-3c.pdf>
- "Monitor Trap Flag (MTF) Usage in EPT-based Guest Physical Memory Monitoring" — <http://hypervsir.blogspot.com/2014/11/monitor-trap-flag-mtf-usage-in-ept.html>
- HyperDbg: Reinventing Hardware-Assisted Debugging (CCS '22), MTF single-stepping in a VMX-root debugger — <https://misc0110.net/files/hyperdbg_ccs22.pdf>
