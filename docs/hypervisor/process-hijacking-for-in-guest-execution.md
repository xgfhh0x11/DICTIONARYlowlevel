# Process hijacking for in-guest execution (DRAKVUF injector)

> A VMI technique: because a hypervisor cannot `fork()` a process into a guest, DRAKVUF traps an existing guest process at a context switch, saves its CPU/stack state, redirects execution to make it run a chosen API/syscall, then restores the original state — running arbitrary code in-guest without any in-guest agent.

## Mechanism

!!! note
    A hypervisor sits *below* the guest OS and has no API to create a guest process —
    process creation is a guest-kernel operation. The invariant the injector exploits is
    that the hypervisor **fully controls the vCPU**: it can intercept events, read/write
    guest registers (via the VMCS/VMCB) and read/write guest memory (via the EPT/NPT
    second-level page tables). So instead of *creating* a process, DRAKVUF **hijacks**
    one that already exists. It sets a trap on the guest context switch — concretely a
    write to **CR3** (the page-table base; a CR3 change marks a process switch) — so a
    VM-exit fires whenever scheduling changes the active address space. When the target
    process is scheduled, the injector plants a breakpoint on the first userspace
    instruction; hitting it causes another VM-exit that hands control to the hypervisor
    while that process is live and in a known state. The hypervisor then **snapshots the
    register and stack state**, rewrites RIP/RSP and argument registers to invoke a
    chosen function (a `syscall` instruction in the Linux vDSO, or a Windows API like
    `CreateProcessA`), lets the guest run it, harvests the result, and **restores the
    saved state** so the victim process continues as if nothing happened. This crosses
    the host→guest control boundary cleanly: arbitrary in-guest execution with no agent,
    driver, or on-disk footprint inside the guest.

## Walkthrough

Public material: DRAKVUF docs and CERT Polska's GSoC Linux-injector write-up.
Conceptual path (no novel weaponization):

1. **Trap the context switch.** Install a CR3-write (mov-to-CR3) intercept. On each
   VM-exit, compare the new CR3 against the target process's page-table base.

   ```text
   # DRAKVUF-style invocation: hijack an existing process to launch a sample
   drakvuf -r <kernel.json> -d <domain> \
           -i <inject_pid> -e "C:\\Windows\\System32\\sample.exe" -m createproc
   #  -i  PID of the process to hijack   -m  injection method
   ```

2. **Catch the target in userspace.** When CR3 matches, set a breakpoint on the first
   instruction the process will execute after returning to userspace. Hitting it yields
   a VM-exit with the victim live.

3. **Save state, redirect, execute.** Snapshot GPRs + relevant stack. Set up arguments
   per the platform ABI; point RIP at a `syscall` in the **vDSO** (Linux) or at the
   target API entry (Windows), pushing a fake return address that re-traps the
   hypervisor on completion. Resume the guest so it runs the call in-process.

4. **Harvest and restore.** On the completion trap, read the return value / out-params
   from guest registers/memory, then **write back the saved register and stack state**
   so the hijacked process resumes its original execution.

??? example "Why this is stealthy / agentless"
    No code is left resident in the guest: memory is restored and (with `--fuzz`-style
    or doppelgänging variants) the payload can be mapped without touching the guest
    filesystem. From inside the guest, the only artifact is a brief, self-healing
    detour in one process's control flow.

!!! warning
    This is a defensive/analysis primitive (sandboxing, malware detonation, VMI
    research) — but the same hijack gives a host-level attacker arbitrary in-guest code
    execution. Treat any out-of-band CR3-trap-driven control-flow detour as a strong
    introspection/compromise signal.

## Detection

- From the guest: the technique restores state, so persistent artifacts are minimal;
  look for transient control-flow anomalies — an unexpected `syscall`/API call issued
  from a vDSO/return address that doesn't match the call site, or short single-step/
  breakpoint storms on one process.
- From the platform: CR3/MTF (monitor-trap-flag) and INT3 (`0xCC`) breakpoint activity
  driven from outside the guest; co-occurrence with [DRAKVUF stealth INT3 breakpoint
  injection](drakvuf-stealth-int3-breakpoint-injection.md) and
  [VMI breakpoint injection](vmi-breakpoint-injection.md).
- Integrity checks of executable pages can catch the (brief) breakpoint patching if not
  hidden via EPT split.

## Mitigation

- Restrict who can run a hypervisor/VMI tool against a domain — host-level access is the
  prerequisite; this is a trust-boundary control, not a guest-side fix.
- For anti-analysis-aware threats, defenders harden the introspection itself (hidden
  breakpoints, EPT-based stealth) so hijacking is not trivially detectable; conversely,
  guests wanting to resist instrumentation can monitor for the control-flow detours
  above.
- In production VMs, treat unexplained CR3-trap-driven injection as a host-compromise
  indicator and investigate the hypervisor layer.

## References

- [DRAKVUF — Black-box Binary Analysis System](https://drakvuf.com/)
- [CERT Polska — Linux Injector for automated malware analysis (GSoC)](https://cert.pl/en/posts/2021/08/gsoc-linux-injector/)
- [Improve process injection feature of DRAKVUF (GSoC, The Honeynet Project)](https://mdolmen.github.io/GSoC/)
- Related: [DRAKVUF stealth INT3 breakpoint injection](drakvuf-stealth-int3-breakpoint-injection.md), [VMI breakpoint injection](vmi-breakpoint-injection.md), [page-fault injection into guest](page-fault-injection-into-guest.md), [guest state reconstruction](guest-state-reconstruction.md)
