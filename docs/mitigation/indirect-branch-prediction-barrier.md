# Indirect Branch Prediction Barrier

> IBPB is an x86 indirect-branch control (write `IA32_PRED_CMD` bit 0) that flushes the indirect branch predictors at a privilege/context boundary so pre-barrier software cannot steer post-barrier indirect-branch predictions — used against Spectre-v2 cross-context BTI training.

## Mechanism

!!! note
    **Invariant IBPB enforces:** software that executed *before* the barrier
    cannot control the predicted targets of indirect branches executed *after*
    the barrier on the same logical processor. The kernel issues the barrier by
    doing a `WRMSR` to the `IA32_PRED_CMD` MSR with bit 0 (IBPB) set; this
    invalidates / flushes the Branch Target Buffer state that an attacker may
    have poisoned. Support is enumerated through CPUID (the same Intel feature
    bit that enumerates IBRS; AMD enumerates IBPB separately).

Per the kernel Spectre documentation, IBPB is used to clear the branch target
buffer at a context boundary:

> the Indirect Branch Prediction Barrier (IBPB) is issued to clear the branch
> target buffer when context switching to and from such process

This provides isolation between processes of different trust domains (and is one
piece of the user-space Spectre-v2 mitigation alongside STIBP).

!!! warning
    IBPB is a *one-shot* barrier, not a persistent mode like IBRS. It only
    affects predictions made after the write; the kernel must re-issue it at
    each boundary it wants to protect (notably context switches between mutually
    distrusting processes and VM exits). A `WRMSR` to `IA32_PRED_CMD` is not
    architecturally serializing.

## Walkthrough

??? example "Observe IBPB usage in the spectre_v2 sysfs node"
    The barrier's deployment policy is reported as part of the Spectre v2
    status string:

    ```text
    $ cat /sys/devices/system/cpu/vulnerabilities/spectre_v2
    Mitigation: Enhanced IBRS, IBPB: conditional, RSB filling
    ```

    `IBPB: always-on`, `IBPB: conditional`, or `IBPB: disabled` reflect how
    aggressively the kernel inserts the barrier on context switch.

User-space IBPB policy is controlled via the kernel command line, e.g.:

```text
spectre_v2_user=on        # always issue IBPB on context switch + STIBP
spectre_v2_user=prctl     # opt-in per task via prctl(PR_SET_SPECULATION_CTRL)
spectre_v2_user=seccomp   # IBPB for seccomp-confined tasks
```

Check that the CPU enumerates the feature:

```text
$ grep -o 'ibpb' /proc/cpuinfo | head -1
ibpb
```

## Detection

Presence of `ibpb` in `/proc/cpuinfo` flags indicates hardware/microcode
support; the `IBPB:` field in the `spectre_v2` sysfs node shows whether and how
the kernel is using it.

## Mitigation

IBPB pairs with [retpoline](retpoline.md) /
[IBRS](indirect-branch-restricted-speculation.md) /
[enhanced IBRS](enhanced-ibrs.md) for full Spectre-v2 coverage and with
[STIBP](single-thread-indirect-branch-predictors.md) for the SMT dimension.
Note that [Indirect Target Selection](indirect-target-selection-mitigation.md)
(CVE-2024-28956) showed IBPB could be undermined on some parts unless updated
microcode is applied. All of these depend on
[microcode mitigations](microcode-mitigations.md).

## References

- [Spectre Side Channels — The Linux Kernel documentation](https://docs.kernel.org/admin-guide/hw-vuln/spectre.html)
- [spectre.rst (kernel.org)](https://www.kernel.org/doc/Documentation/admin-guide/hw-vuln/spectre.rst)
