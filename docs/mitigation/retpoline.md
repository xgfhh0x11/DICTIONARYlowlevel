# Retpoline

> Google's "return trampoline": rewrite every indirect `call`/`jmp` so the CPU's speculative path is captured in a `pause`/`lfence` loop instead of following a poisoned BTB target — defeating Spectre v2 branch target injection.

## Mechanism

!!! note "Why it works"
    Spectre v2 (branch target injection)
    works because an attacker trains the **Branch Target Buffer (BTB)** so that a
    victim's indirect branch (`call *%rax`, `jmp *%rdx`) speculatively jumps to an
    attacker-chosen gadget before the real target is resolved.

    A retpoline removes the indirect branch from the speculation path entirely.
    The trick: the only branch the CPU has left to predict is a **`ret`**, and
    `ret` is predicted from the **Return Stack Buffer (RSB)**, *not* the BTB.
    By arranging a direct `call` first, the construction plants an RSB entry that
    points at a safe, benign `pause`/`lfence` loop. Meanwhile the actual return
    address on the stack is overwritten with the genuine target.

    The result is an invariant: *architecturally* the `ret` goes to the real
    target; *speculatively* the RSB sends the CPU into the spin loop, where it
    spins harmlessly until the misprediction is resolved. The attacker's poisoned
    BTB entry is never consulted, so there is no window to reach a gadget.

## Walkthrough

**1. The classic thunk.** For an indirect branch to `*%r11`, the compiler emits a
direct `call` into a trampoline instead. The construction (per Google's
disclosure) is:

```asm
    call set_up_target          ; (1) push return addr -> trains RSB to capture_spec
capture_spec:
    pause                       ; (4) speculation is trapped here, spinning
    jmp capture_spec
set_up_target:
    mov %r11, (%rsp)            ; (2) overwrite return addr with the REAL target
    ret                         ; (3) architecturally returns to *%r11
```

- `(1)` the direct `call` pushes `capture_spec` as the return address and creates
  an RSB entry predicting a return to `capture_spec`.
- `(2)` the real target (`%r11`) is written over the on-stack return address.
- `(3)` `ret` architecturally jumps to the real target; speculatively the CPU
  consumes the RSB entry from `(1)` and lands in the `pause` loop at `(4)`.

`pause` (and on some variants `lfence`) keeps the speculative loop from consuming
execution resources, so it cannot be steered toward a sensitive gadget.

**2. Building a kernel with retpolines.** The compiler generates the thunks; the
kernel links against an external thunk so it can be hot-patched:

```text
# GCC
-mindirect-branch=thunk-extern -mindirect-branch-register
# Clang
-mretpoline-external-thunk

# Kconfig
CONFIG_MITIGATION_RETPOLINE=y      # (older trees: CONFIG_RETPOLINE)
```

**3. Confirm it is active at runtime.**

```text
$ cat /sys/devices/system/cpu/vulnerabilities/spectre_v2
Mitigation: Retpolines, IBPB: conditional, RSB filling, ...
```

!!! warning "Retpolines do not protect returns"
    Retpoline only neutralizes **indirect calls/jumps**. The whole construction
    leans on `ret` being safe — but on some microarchitectures the `ret`
    predictor *itself* can be trained from the BTB, which is exactly the
    Retbleed flaw. That is why retpoline alone is
    insufficient on affected AMD Zen 1/2 and certain Intel cores, and must be
    paired with a [return thunk](retbleed-return-thunk.md).

## Mitigation

(*Residual risk / bypass.*) Beyond Retbleed, the RSB can **underflow**: when the
RSB runs empty (deep call stacks, context switches, SMM exits) some CPUs fall
back to the BTB for `ret` prediction, reopening the attack. The kernel
counters this with RSB stuffing/filling
on context switch and VM exit. On newer parts, hardware
[eIBRS](enhanced-ibrs.md) is generally preferred over retpoline.

## References

- Google. *Retpoline: a software construct for preventing branch-target-injection.* —
  <https://support.google.com/faqs/answer/7625886>
- The Linux Kernel. *Spectre Side Channels — admin guide.* —
  <https://docs.kernel.org/admin-guide/hw-vuln/spectre.html>
