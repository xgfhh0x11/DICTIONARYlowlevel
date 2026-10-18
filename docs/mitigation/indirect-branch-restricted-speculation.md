# Indirect Branch Restricted Speculation

> IBRS is an x86 control (set `IA32_SPEC_CTRL` bit 0) that prevents indirect branches in a more-privileged mode from being controlled by branch predictions trained by less-privileged software, mitigating Spectre v2 (Branch Target Injection).

## Mechanism

!!! note
    **Invariant IBRS enforces:** while IBRS is set, indirect branches executed
    in a higher-privilege predictor mode are *not* controlled by predictions
    learned from software that ran in a lower-privilege mode (or, on legacy
    IBRS, before IBRS was last set). The OS activates it with a `WRMSR` to the
    `IA32_SPEC_CTRL` MSR setting bit 0 (IBRS). This stops user-mode (or guest)
    code from poisoning the Branch Target Buffer to steer kernel indirect
    branches into a Spectre-v2 disclosure gadget.

From the kernel Spectre documentation, IBRS is engaged around trust boundaries,
for example:

> indirect branch restricted speculation is turned on by default before
> invoking any firmware code to prevent Spectre variant 2 exploits

**Legacy vs Enhanced IBRS.** Legacy IBRS must be toggled by the OS on every
entry into a more-privileged mode (and cleared on return), which is costly.
Enhanced IBRS (eIBRS) is enumerated via `IA32_ARCH_CAPABILITIES` and is set once
at boot; the hardware then isolates predictor entries across privilege modes
continuously. See [enhanced IBRS](enhanced-ibrs.md).

!!! warning
    IBRS only restricts *indirect-branch* prediction control across modes. It
    does not by itself isolate the Branch History Buffer (leaving BHI) and was
    shown insufficient against return-based Spectre-BTI
    ([Retbleed](retbleed-return-thunk.md)) on some eIBRS Intel parts; later
    [Indirect Target Selection](indirect-target-selection-mitigation.md) further
    weakened eIBRS guest/host isolation.

## Walkthrough

??? example "Check the reported mitigation"
    ```text
    $ cat /sys/devices/system/cpu/vulnerabilities/spectre_v2
    Mitigation: IBRS, IBPB: conditional, RSB filling
    ```

    `Mitigation: IBRS` indicates legacy IBRS; `Mitigation: Enhanced IBRS`
    (optionally `+ Retpolines`) indicates the set-once hardware variant.

Force or select the mode from the kernel command line:

```text
spectre_v2=ibrs            # use (legacy) IBRS
spectre_v2=eibrs           # use enhanced IBRS where supported
spectre_v2=retpoline       # use software retpoline instead
spectre_v2=off             # disable (vulnerable)
```

Confirm the CPU/microcode enumerates the feature:

```text
$ grep -o 'ibrs' /proc/cpuinfo | head -1
ibrs
```

## Detection

The `spectre_v2` sysfs node names the active strategy; the kernel warns if
`ibrs` is requested on parts where eIBRS or retpoline is the better default.

## Mitigation

IBRS is one of several interchangeable Spectre-v2 in-kernel strategies along
with [retpoline](retpoline.md) and [enhanced IBRS](enhanced-ibrs.md); it is
typically combined with [IBPB](indirect-branch-prediction-barrier.md) across
context switches, [STIBP](single-thread-indirect-branch-predictors.md) for SMT,
and RSB stuffing. Effectiveness depends
on [microcode mitigations](microcode-mitigations.md).

## References

- [Spectre Side Channels — The Linux Kernel documentation](https://docs.kernel.org/admin-guide/hw-vuln/spectre.html)
- [spectre.rst (kernel.org)](https://www.kernel.org/doc/Documentation/admin-guide/hw-vuln/spectre.rst)
