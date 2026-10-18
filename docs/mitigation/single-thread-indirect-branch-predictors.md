# Single Thread Indirect Branch Predictors

> STIBP isolates indirect-branch prediction between SMT sibling threads on one core, blocking cross-thread Spectre v2 (branch target injection).

## Mechanism

!!! note
    STIBP (Single Thread Indirect Branch Predictors) is an indirect-branch
    control mechanism that **prevents the predicted targets of indirect
    branches on one logical processor from being influenced by software
    running on a sibling logical processor of the same physical core.**

    Spectre v2 (Branch Target Injection, CVE-2017-5715) abuses the fact
    that the indirect Branch Target Buffer (BTB) is a shared microarchitectural
    resource. With simultaneous multithreading (SMT / Hyper-Threading), two
    logical processors share one core's BTB. An attacker on one thread can
    train the predictor so that a victim's indirect branch on the *sibling*
    thread mis-speculates into an attacker-chosen gadget, leaking secrets via
    a cache side channel.

    STIBP closes this specific cross-thread training path. A processor
    enumerates support via `CPUID.(EAX=07H,ECX=0):EDX[27]`. Setting bit 1
    (STIBP) of the `IA32_SPEC_CTRL` MSR (address `0x48`) on a logical
    processor prevents indirect-branch targets on any logical processor of
    that core from being controlled by code on another logical processor of
    the same core.

    Two consequences follow from the theory:

    - STIBP has effect **only when SMT is active**. With one thread per
      core there is no sibling to isolate, so the kernel does not arm it on
      systems without running SMT processors.
    - When IBRS / enhanced IBRS is in effect it already covers cross-thread
      injection, so STIBP need not be set separately. On Intel eIBRS, STIBP
      protection is implied; AMD Automatic IBRS does not protect userspace
      and legacy IBRS clears the bit on return to userspace, so those paths
      explicitly enable STIBP.

## Walkthrough

STIBP is exposed through the `IA32_SPEC_CTRL` MSR. Conceptually the kernel
sets bit 1 alongside any IBRS bit:

```
IA32_SPEC_CTRL (MSR 0x48)
  bit 0  IBRS   - Indirect Branch Restricted Speculation
  bit 1  STIBP  - Single Thread Indirect Branch Predictors
  bit 2  SSBD   - Speculative Store Bypass Disable
```

Because blanket STIBP behaves close to "disable indirect branch
prediction" and caused large regressions on SMT hardware, Linux makes it
opt-in via `spectre_v2_user=`:

```
spectre_v2_user=prctl        # IBPB+STIBP off by default; per-process via prctl()
spectre_v2_user=prctl,ibpb   # IBPB applied globally; STIBP only for opted-in tasks
spectre_v2_user=seccomp      # like prctl, but seccomp tasks get STIBP unconditionally
spectre_v2_user=seccomp,ibpb # IBPB global; STIBP for seccomp + opted-in tasks
spectre_v2_user=on           # force STIBP/IBPB on
spectre_v2_user=off          # disable
spectre_v2_user=auto         # kernel chooses
```

Check the runtime state, including the STIBP status line:

```bash
cat /sys/devices/system/cpu/vulnerabilities/spectre_v2
# e.g. Mitigation: Enhanced IBRS, IBPB: conditional, RSB filling, ...; STIBP: conditional
```

The sysfs report uses one of:

- `STIBP: disabled`
- `STIBP: forced`
- `STIBP: conditional`

A task can request per-process protection with `prctl()`:

```c
#include <sys/prctl.h>
prctl(PR_SET_SPECULATION_CTRL, PR_SPEC_INDIRECT_BRANCH,
      PR_SPEC_DISABLE, 0, 0);   /* enable STIBP for this task */
```

!!! warning
    Blanket STIBP can be a large performance hit. As discussed when the
    default was changed, enabling it broadly effectively turns off indirect
    branch prediction for affected workloads, which is why the kernel ships
    it as conditional/opt-in rather than always-on. STIBP is also disabled
    on any system that does not actually have SMT-enabled processors running.

## Detection

`/sys/devices/system/cpu/vulnerabilities/spectre_v2` reports whether STIBP
is `disabled`, `forced`, or `conditional`. CPUID leaf 7 EDX bit 27
indicates hardware support; the value of `IA32_SPEC_CTRL[1]` (readable via
the `msr` driver as register `0x48`) reflects whether it is currently set.

## Mitigation

Scope and limitations:

- **Only the cross-thread (sibling) path.** STIBP does not address same-thread
  Spectre v2; that needs [retpoline](retpoline.md),
  [indirect-branch-restricted-speculation](indirect-branch-restricted-speculation.md),
  or [enhanced-ibrs](enhanced-ibrs.md). It also does not flush prior BTB
  training within a context switch — that is
  [indirect-branch-prediction-barrier](indirect-branch-prediction-barrier.md)
  (IBPB).
- **Redundant under IBRS/eIBRS.** When IBRS is active for the relevant
  privilege transitions, STIBP is unnecessary, so the kernel avoids
  double-arming it.
- **SMT-gated.** No effect (and not enabled) without active SMT siblings.

## References

- [Spectre Side Channels — The Linux Kernel documentation](https://docs.kernel.org/admin-guide/hw-vuln/spectre.html)
- [Spectre Side Channels — spectre.rst (kernel.org)](https://www.kernel.org/doc/Documentation/admin-guide/hw-vuln/spectre.rst)
- [Taming STIBP (LWN.net)](https://lwn.net/Articles/773118/)
