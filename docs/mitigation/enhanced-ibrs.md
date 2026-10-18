# Enhanced IBRS

> Intel's "set once" hardware Spectre v2 mitigation (IBRS_ALL): set `IA32_SPEC_CTRL.IBRS=1` once at boot and the CPU restricts indirect-branch prediction across privilege levels in hardware.

## Mechanism

!!! note
    Legacy IBRS requires the OS to `WRMSR` to `IA32_SPEC_CTRL.IBRS` on every
    transition into a more-privileged predictor mode (and clear it on return),
    which is expensive. Enhanced IBRS systems enable IBRS protection **once at
    boot** by setting the IBRS bit; branch-predictor entries are then isolated
    between privilege modes by hardware, so user-mode code cannot poison kernel
    indirect-branch targets. On Intel eIBRS parts this also covers cross-thread
    (SMT) injection, implicitly providing STIBP. Capability is enumerated via the
    `IA32_ARCH_CAPABILITIES[IBRS_ALL]` bit.

A documented limitation: the **Branch History Buffer (BHB) is not isolated**
between modes even with eIBRS, leaving Branch History Injection (BHI) exposure
that needs `BHI_DIS_S`.

## Walkthrough

Detection conditions (per CHIPSEC's spectre_v2 module):

```text
CPUID.(EAX=7H,ECX=0):EDX[29] == 1   -> IA32_ARCH_CAPABILITIES present
IA32_ARCH_CAPABILITIES[IBRS_ALL] == 1 -> CPU supports enhanced IBRS
IA32_SPEC_CTRL[IBRS] == 1            -> OS has activated it
```

On Linux, mitigation status is at
`/sys/devices/system/cpu/vulnerabilities/spectre_v2`:

```text
$ cat /sys/devices/system/cpu/vulnerabilities/spectre_v2
Mitigation: Enhanced IBRS, IBPB: conditional, RSB filling
```

(vs `Mitigation: IBRS` for legacy.)

## Detection

The sysfs `spectre_v2` node distinguishes Enhanced IBRS from legacy IBRS; the
kernel warns when "ibrs" is manually selected on eIBRS parts (redundant).

## Mitigation

eIBRS isolation was later shown insufficient against
[Retbleed](retbleed-return-thunk.md) (return-based Spectre-BTI on some eIBRS
Intel parts) and **BHI** (BHB not mode-isolated). Verified kernel-doc note:

> although branch predictor entries are isolated between modes when eIBRS is
> enabled, the BHB itself is not isolated between modes

requiring `BHI_DIS_S` or software BHB-clearing. Compare
[IBRS](indirect-branch-restricted-speculation.md) and
[retpoline](retpoline.md).

## References

- [Spectre Side Channels — The Linux Kernel documentation](https://docs.kernel.org/admin-guide/hw-vuln/spectre.html)
- [chipsec.modules.common.cpu.spectre_v2 — CHIPSEC documentation](https://chipsec.github.io/modules/chipsec.modules.common.cpu.spectre_v2.html)
