# Intel CET Shadow Stack

> Hardware shadow stack that keeps a protected second copy of every return address so a stack-buffer overwrite of the normal return address is caught at `RET` by a control-protection (#CP) fault, neutralizing ROP.

## Mechanism

!!! note "Why it works"
    Return-oriented programming depends on a single invariant: the address that
    `RET` consumes lives in attacker-writable memory (the normal stack). CET's
    Shadow Stack breaks that invariant by maintaining a **second, hardware-managed
    copy** of the return address on a separate page that ordinary stores cannot
    touch.

    - On a `CALL`, the processor pushes the return address to **both** the normal
      stack and the shadow stack. On `RET`, it pops the shadow-stack copy and
      compares it to the normal-stack copy. *If the two differ, the processor
      raises a control-protection (#CP) fault.* (Linux: "the processor pushes the
      return address to both the normal stack and the shadow stack ... if the two
      differ, the processor raises a control-protection fault.")
    - The shadow stack lives on pages with a special **"shadow stack"** memory
      type. They are not writable by normal `MOV`; only the call/return machinery
      and the dedicated `WRSS`/`INCSSP`/`RSTORSSP` instructions touch them, and
      `WRSS` must be separately enabled (`ARCH_SHSTK_WRSS`). So a heap/stack
      overflow that rewrites the saved return address leaves the shadow copy
      intact, and the mismatch is detected before control transfers.
    - The shadow-stack pointer is an architectural register, the **SSP**. It
      cannot be named as a normal operand; software reads it with `RDSSP` and
      adjusts it only through constrained instructions (`INCSSP` to unwind frames,
      `RSTORSSP`/`SAVEPREVSSP` plus restore tokens to switch stacks).
    - Enablement is per-mode via the `IA32_U_CET` (user) / `IA32_S_CET`
      (supervisor) MSRs; userspace turns it on with `arch_prctl(ARCH_SHSTK_ENABLE,
      ARCH_SHSTK_SHSTK)`, gated by `CONFIG_X86_USER_SHADOW_STACK` and the
      `user_shstk` CPU feature.

    Invariant: *the return target is taken from memory the attacker cannot forge.*
    A corrupted normal-stack return address can no longer redirect `RET`; it only
    produces a fault.

## Walkthrough

**1. Confirm hardware + kernel support.** The `user_shstk` flag in `/proc/cpuinfo`
indicates userspace shadow-stack support; the Kconfig option is
`X86_USER_SHADOW_STACK`, and `nousershstk` disables it at boot.

```text
$ grep -o user_shstk /proc/cpuinfo | head -1
user_shstk
```

**2. Check that a binary opted in.** GCC/Clang emit a GNU-property note when built
with `-fcf-protection`; `readelf` shows the SHSTK feature:

```text
$ readelf -n ./app | grep -a SHSTK
      Properties: x86 feature: SHSTK
```

**3. A glibc launched with shadow stack reports it per-thread.** The kernel exposes
the live state in `/proc/$PID/status`:

```text
$ cat /proc/self/status | grep x86_Thread_features
x86_Thread_features:        shstk
x86_Thread_features_locked: shstk
```

**4. Enable it programmatically** (the path glibc's startup takes):

```text
#include <asm/prctl.h>
/* feature bits: ARCH_SHSTK_SHSTK, ARCH_SHSTK_WRSS */
arch_prctl(ARCH_SHSTK_ENABLE, ARCH_SHSTK_SHSTK);
/* ARCH_SHSTK_LOCK pins the setting; ARCH_SHSTK_STATUS reads it back */
```

**5. Observe the fault on a ROP attempt.** Overwrite the saved return address on
the normal stack and let the function return: the shadow copy still holds the real
caller, the two disagree, and the CPU delivers #CP. Linux turns this into a fatal
`SIGSEGV` with a control-protection signal code rather than transferring to the
gadget.

??? example "Signal-handling detail (why handlers still work)"
    ```text
    On a signal, "the old pre-signal state is pushed on the stack. When shadow
    stack is enabled, the shadow stack specific state is pushed onto the shadow
    stack" — the old SSP is saved in a special token with bit 63 set, then
    verified and restored on sigreturn so the handler's own returns stay
    protected.
    ```

!!! warning "Scope and residual risk"
    Shadow Stack protects **backward edges** (returns) only. Forward-edge hijacks
    (corrupting an indirect `CALL`/`JMP` target) are unaffected — that is the job
    of [Indirect Branch Tracking](intel-cet-indirect-branch-tracking.md).
    Whole-program coverage also needs every library compiled with
    `-fcf-protection`; a single non-CET DSO can leave returns unprotected unless
    enforcement is strict.

## Mitigation

(*Residual risk / what still gets through.*) Returns are covered, but attacks that
never corrupt a return address survive: pure JOP/COOP forward-edge chains, and the
specific counterfeit-object bypass
that reuses real C++ virtual-call sites. Pairing the shadow stack with IBT (and
finer forward-edge CFI such as [FineIBT](fineibt.md)) is required for meaningful
control-flow integrity.

## References

- The Linux Kernel. *Control-flow Enforcement Technology (CET) Shadow Stack.* —
  <https://docs.kernel.org/next/x86/shstk.html>
- The Linux Kernel (v6.6). *CET Shadow Stack.* —
  <https://www.kernel.org/doc/html/v6.6/arch/x86/shstk.html>
