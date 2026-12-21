# Kernel task port (tfp0)

> Conceptual catalogue of the iOS/macOS kernel task port — a send right to `kernel_task`'s Mach port that grants arbitrary kernel read/write, the canonical post-exploitation "win" primitive.

## Mechanism

!!! note "Why it is total"
    Every XNU task is represented by a task port; a *send right* to a task's
    port lets the holder call the task/VM Mach APIs against it. The kernel is
    itself a task (`kernel_task`, PID 0). A send right to `kernel_task`'s port
    therefore lets a user process call `mach_vm_read` / `mach_vm_write` (and
    `mach_vm_allocate`) against **kernel address space** — arbitrary kernel
    memory read/write, plus code injection. `task_for_pid(0)` is the historical
    API path, hence "tfp0".

This crosses the user/kernel isolation boundary completely: once held, every
later step (patching, injection, persistence) is just memory access.

## Walkthrough

High-level (iPhone Wiki, Project Zero):

1. **Build, don't ask.** Apple withholds the real `kernel_task` port from user
   space on iOS, so modern exploits forge a **fake task / fake Mach port** whose
   vm_map field points at the kernel's map (see `mach-port-use-after-free`).
2. **Insert a send right** to that fake port into the attacker's port namespace.
3. **Use it.** `mach_vm_read` / `mach_vm_write` give clean, arbitrary R/W;
   exploitation is effectively over.
4. (Older jailbreaks instead patched the kernel to re-allow `task_for_pid(0)` —
   the "tfp0 patch".)

## Detection

- A usable `kernel_task` send right in a non-kernel process is itself the
  anomaly.
- Panics from fake-port / `zone_require` validation.
- Integrity checks finding modified kernel text or task structures; on macOS,
  requests for `kernel_task` via processor-set APIs from unexpected callers.

## Mitigation

- Apple hardened/zeroed access to the real `kernel_task` port; `zone_require`
  and fake-port hardening make forged task ports far harder.
- **PAC** signs kernel pointers/vtables, blocking the pivot from R/W to code
  execution.
- **PPL** protects page tables / code-signing state even with kernel R/W;
  **KTRR** makes kernel text hardware read-only.
- Post-iOS 13/14 trend toward not exposing a single global tfp0 after a kernel
  bug.

## References

- [Kernel Task (The iPhone Wiki)](https://www.theiphonewiki.com/wiki/Kernel_Task)
- [A survey of recent iOS kernel exploits (Brandon Azad, Project Zero)](https://projectzero.google/2020/06/a-survey-of-recent-ios-kernel-exploits.html)
