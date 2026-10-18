# Indirect Target Selection mitigation

> ITS (CVE-2024-28956, INTEL-SA-01153) is a 2025-disclosed Intel branch-predictor flaw where indirect-branch/RET predictions for instructions in a cacheline's lower half can be selected from a different branch; the kernel mitigates it with aligned thunks, retpolines and RSB stuffing.

## Mechanism

!!! note
    **What the bug breaks:** because the predictor indexes on incomplete
    target/IP bits, an indirect branch (or `RET`) whose instruction sits in the
    *lower half of a cacheline* can have its prediction *selected from a
    different branch*. This lets an attacker reach gadgets across boundaries
    even on parts with hardware Spectre-v2 mitigations. Per Intel/kernel docs it
    impacts three things: guest/host isolation under eIBRS, intra-mode BTI via
    in-kernel training, and the effectiveness of IBPB.

    **Invariant the mitigation restores:** vulnerable indirect branches and
    `RET`s are relocated so they cannot be mis-selected — the kernel moves them
    to cacheline positions safe from this prediction.

ITS is CVE-2024-28956 (CVSS 4.7, Medium), disclosed May 2025 as part of the
"Training Solo" research by VU Amsterdam (VUSec). Per the Debian tracker:

> Exposure of Sensitive Information in Shared Microarchitectural Structures
> during Transient Execution for some Intel(R) Processors may allow an
> authenticated user to potentially enable information disclosure via local
> access.

Affected: Intel parts supporting Enhanced IBRS released before Alder Lake —
roughly Cascade Lake up to (but not including) CPUs with `BHI_CTRL`
(Alder Lake / Sapphire Rapids). Intel Atom cores are not affected.

## Walkthrough

The kernel deploys three defenses (from the ITS admin-guide doc):

- **Aligned thunks** — relocate indirect branches and `RET`s to safe cacheline
  positions.
- **Retpoline** — when [retpoline](retpoline.md) is enabled, thunks are applied
  only to vulnerable `RET`s, since retpoline already protects indirect branches.
- **RSB stuffing** — [call depth tracking](call-depth-tracking.md) /
  RSB stuffing covers ITS-vulnerable
  `RET`s.

??? example "Read the new vulnerabilities entry"
    ```text
    $ cat /sys/devices/system/cpu/vulnerabilities/indirect_target_selection
    Mitigation: Aligned branch/return thunks
    ```

    Other reported values include `Not affected`, `Vulnerable`, and
    `Mitigation: Retpolines, Stuffing RSB`.

Control via the kernel command line parameter:

```text
indirect_target_selection=on      # default
indirect_target_selection=off
indirect_target_selection=vmexit  # mitigate only the guest->host (VMEXIT) case
indirect_target_selection=stuff   # use RSB stuffing
indirect_target_selection=force   # force mitigation even if not enumerated
```

!!! warning
    Full mitigation requires updated microcode in addition to the kernel
    changes; Intel's guidance is to apply the firmware/microcode update from the
    system manufacturer. The kernel thunk/RSB strategies layer on top of that.

## Detection

The dedicated sysfs node
`/sys/devices/system/cpu/vulnerabilities/indirect_target_selection` reports
affected/mitigation state; `Vulnerable` there indicates missing microcode or a
disabled mitigation.

## Mitigation

ITS is closely related to the rest of the Spectre-v2 family:
[IBPB](indirect-branch-prediction-barrier.md),
[(enhanced) IBRS](enhanced-ibrs.md), [retpoline](retpoline.md),
[Retbleed return thunks](retbleed-return-thunk.md) and
RSB stuffing, all gated by available
[microcode mitigations](microcode-mitigations.md).

## References

- [Indirect Target Selection (ITS) — The Linux Kernel documentation](https://docs.kernel.org/admin-guide/hw-vuln/indirect-target-selection.html)
- [CVE-2024-28956 — Debian security tracker](https://security-tracker.debian.org/tracker/CVE-2024-28956)
