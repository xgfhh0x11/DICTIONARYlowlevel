# Hyper-breakpoint (EPT-backed VMI breakpoint)

> A breakpoint enforced by the hypervisor through Extended Page Table permissions or trap-and-restore, so execution traps to VMX root **without leaving a guest-visible 0xCC** in memory — the stealthy alternative to an in-guest `int3` software breakpoint.

## Mechanism

!!! note "Why it works"
    A classic software breakpoint patches the target byte with `0xCC` (`int3`),
    so a memory read by the guest *sees the patch* — trivially detectable by
    integrity checks. A **hyper-breakpoint** instead enforces the breakpoint from
    outside the guest, in the hypervisor, leaving the original instruction bytes
    intact in guest-visible memory.

    The execute-trap variant uses **Extended Page Tables (EPT)**. The hypervisor
    removes **execute** permission from the target's guest physical page (while
    leaving read/write intact). When the guest CPU fetches an instruction from
    that page, the CPU raises an **EPT violation**, causing a VM-exit to VMX root.
    The hypervisor now "has" the breakpoint: it can inspect or modify register/
    memory state, log the event, or deliver a debug notification — all while the
    guest's bytes are unmodified, so an in-guest memory scanner reading the page
    sees pristine code.

    To let execution proceed past the trapped page, the hypervisor must run the
    real instruction(s) and then re-arm. Public hyper-breakpoint designs differ
    in *how* they do that — captured by three variants:

    - **EPT switching (altp2m):** keep two EPT views — one with the page
      executable, one without — and atomically flip the active EPTP to run one
      instruction, then flip back. (See `ept-switch-single-step.md`.)
    - **Instruction repair:** temporarily restore execute permission on the page,
      single-step exactly one instruction via the **Monitor Trap Flag (MTF)**,
      then re-remove execute. (See `guest-single-stepping.md`.)
    - **Instruction emulation:** decode and emulate the single trapped
      instruction inside the hypervisor without ever relaxing EPT, then continue.

    All three preserve the invariant: the guest never sees a modified byte and
    never receives a `#BP` it can attribute to a debugger. (By contrast, a
    *classic* EPT hook — e.g. HyperDbg's — deliberately writes a hidden `0xCC` /
    `#BP` and is therefore the guest-visible cousin of this technique.)

## Walkthrough

!!! warning "Requires VMX root / a hypervisor you control"
    The EPT-violation + step/emulate loop below follows public VT-x introspection
    write-ups (HyperDbg, DRAKVUF, and the hyper-breakpoint variant comparison).
    EPT switching specifically relies on Xen `altp2m`.

**1. Arm the breakpoint** — strip execute from the target GPA:

```c
ept_set_perms(target_gpa, /*R*/1, /*W*/1, /*X*/0);   // exec now faults
```

**2. Trap on execution** — the fetch faults to the hypervisor:

```text
[vmexit] reason=EPT_VIOLATION gpa=<target> access=exec  -> hyper-breakpoint hit
         inspect RIP/registers, log, notify debugger ...
```

**3. Step past it** — pick one variant to run the real instruction:

```c
// (a) instruction repair
ept_set_perms(target_gpa, 1,1,1);   // restore X
set_mtf();                          // arm MTF (one-instruction step)
// VM-entry; MTF VM-exit (basic reason 37) after one instruction:
ept_set_perms(target_gpa, 1,1,0);   // re-protect
clear_mtf();

// (b) EPT switching
switch_to_view(exec_view);  step_one_via_mtf();  switch_to_view(trap_view);

// (c) instruction emulation
emulate_one_instruction_at(RIP);    // never relax EPT
```

??? example "Stealth comparison vs. guest-visible int3"
    ```text
    hyper-breakpoint (EPT exec-trap):
      guest reads target page  -> ORIGINAL bytes        (no 0xCC present)
      guest executes target    -> EPT violation -> trap to hypervisor (invisible)

    classic software breakpoint:
      guest reads target page  -> sees 0xCC             (detectable patch)
      guest executes target    -> #BP delivered in-guest (debugger inferable)
    ```

The variants trade off cost and fidelity: emulation needs a complete, correct
decoder; MTF repair adds two VM-exits per hit; EPT switching avoids re-stepping
permission churn but requires `altp2m`. A public performance comparison of these
hyper-breakpoint variants quantifies the trade-offs.

## Detection

- **In-guest:** memory comparison fails (bytes are unmodified), so detection
  falls back to **timing** — each hit incurs EPT-violation VM-exits (and, for the
  repair variant, an extra MTF exit), inflating execution time of the trapped
  region by orders of magnitude.
- **From the host:** repeated EPT violations on a single GFN, paired with MTF
  exits or frequent EPTP switches, are a clear hyper-breakpoint signature in
  hypervisor telemetry.

## Mitigation

- **Guest-side:** measure code by *execute-and-time* / execute-and-hash paths the
  hypervisor cannot satisfy from a clean shadow, rather than by reading bytes;
  rely on hardware attestation for integrity guarantees.
- **Host-side:** gate the EPT-permission and `altp2m` controls so untrusted
  domains cannot arm hyper-breakpoints, and alert on sustained per-GFN
  violation/MTF storms that indicate stealth instrumentation.

## References

- "EPT Switching vs. Instruction Repair vs. Instruction Emulation: A Performance Comparison of Hyper-Breakpoint Variants" — <https://www.mdpi.com/2673-4117/6/10/278>
- HyperDbg: Reinventing Hardware-Assisted Debugging (CCS '22) — EPT hidden hooks vs. classic int3 EPT hooks — <https://misc0110.net/files/hyperdbg_ccs22.pdf>
- "Hypervisors for Memory Introspection and Reverse Engineering" (secret.club) — <https://secret.club/2025/06/02/hypervisors-for-memory-introspection-and-reverse-engineering.html>
