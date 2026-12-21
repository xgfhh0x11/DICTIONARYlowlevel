# Win32k user-mode callback abuse (KeUserModeCallback r0->r3)

> The legitimate win32k mechanism that calls from kernel back into user mode (`KeUserModeCallback` / `KernelCallbackTable`), abused to intercept `xxxClient*` callbacks and mutate kernel state mid-syscall.

## Mechanism

!!! note "Invariant: kernel state must stay consistent across a re-entrant boundary"
    win32k frequently needs to call **back into user mode** in the middle of a syscall —
    to run application hooks, allocate window class extra bytes, paint, etc. It does this
    via `KeUserModeCallback`, which dispatches through user mode's
    `KiUserCallbackDispatcher` to a function table whose pointer lives in the **PEB**
    (`PEB.KernelCallbackTable`, i.e. USER32's `apfnDispatch`), indexed by an `ApiNumber`.

    The boundary itself is not a bug — it is by design. The danger is that the kernel
    routine that issued the callback has often **already captured pointers, flags, or
    object references** and assumes they are still valid when the callback returns. Because
    the callback runs **attacker-controlled user code**, the attacker can re-enter win32k
    (free a window, change an object's type/flag, resize extra bytes, etc.) so that the
    kernel's cached assumptions become stale. This re-entrancy is the root enabler of a
    whole family of win32k LPEs ("smash-the-ref" UAFs, type/flag desync bugs).

## Walkthrough

Conceptual, drawn from public analyses (j00ru, Mandt BH US 2011, CVE-2021-1732 writeups):

1. Load `user32.dll` so the process has an initialized `KernelCallbackTable` in its PEB.
2. **Hook a callback slot**: overwrite (or shadow) the entry in `PEB.KernelCallbackTable`
   for the target `xxxClient*` dispatch (e.g. the routine invoked during window creation),
   pointing it at attacker code.
3. Trigger a win32k operation that performs that callback (creating a window, processing a
   message, etc.). Execution transitions r0 -> r3 into the hook.
4. Inside the hook, **mutate kernel-visible state**: free or reallocate the object under
   construction, flip a type/length flag via another syscall, or shrink/grow a buffer the
   kernel still references.
5. Return via `NtCallbackReturn` (optionally supplying a controlled return value). The
   kernel resumes trusting now-stale state, yielding an OOB write, UAF, or type confusion.

??? example "Why the desync matters (schematic)"
    ```text
    kernel: capture ptr P / flag F   --->  KeUserModeCallback (r0->r3)
                                            attacker hook: free(P) or set F'
    kernel: <-- NtCallbackReturn      <---  resumes using P / F  (now stale)
    ```

## Detection

- **Telemetry on the PEB callback table**: a user process writing to / remapping its own
  `KernelCallbackTable` region, or pointing entries outside `user32.dll`, is highly
  anomalous and is a strong hunting signal.
- Sequences where a single thread, deep inside a window-management syscall, re-enters
  win32k with object-mutating calls (`NtUserConsoleControl`, `NtUserSetWindowLongPtr`,
  `DestroyWindow`) during a callback window.
- Frequent `NtCallbackReturn` with unusual/large return values correlated with subsequent
  out-of-bounds behaviour or bugchecks.
- Post-exploitation: a low-privileged process transitioning to SYSTEM token shortly after
  heavy GDI/USER syscall activity.

## Mitigation

- **Win32k system-call filtering** (process-mitigation policy
  `ProcessSystemCallDisablePolicy`): for processes that never need GDI/USER (many browser
  and sandboxed renderers), this removes the win32k surface — and thus the callback
  surface — entirely.
- Microsoft has progressively hardened callbacks by **re-validating object state after the
  callback returns** (the standard patch shape for this bug class, e.g. CVE-2021-1732 /
  CVE-2022-21882) rather than trusting pre-callback captures.
- Keep current on win32k patches; treat any callback-reachable type/flag handling as the
  highest-risk surface.
- Defence-in-depth: HVCI/VBS, SMEP (prevents the kernel executing user pages even if a
  callback is abused), and pool hardening.

## References

- [Kernel exploitation: r0 to r3 transitions via KeUserModeCallback — j00ru](https://j00ru.vexillium.org/2010/09/kernel-exploitation-r0-to-r3-transitions-via-keusermodecallback/)
- [Kernel Attacks through User-Mode Callbacks — T. Mandt, Black Hat US 2011](https://media.blackhat.com/bh-us-11/Mandt/BH_US_11_Mandt_win32k_WP.pdf)
- [Exploitability Analysis: Smash the Ref bug class — Rapid7](https://www.rapid7.com/blog/post/2020/09/30/exploitability-analysis-smash-the-ref-bug-class/)

## See also

- [hevd-type-confusion-scenario.md](hevd-type-confusion-scenario.md)
- [eprocess-token-stealing.md](eprocess-token-stealing.md)
