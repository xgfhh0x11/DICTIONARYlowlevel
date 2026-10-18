# Microcode mitigations

> Many CPU-vulnerability mitigations need a microcode update first: the patch adds the primitive (a buffer-clearing VERW, an extended IBPB) that kernel software then drives — without it the kernel can only manage a best-effort or "Vulnerable: no microcode" state.

## Mechanism

!!! note "Why it works"
    Speculative-execution and data-sampling flaws (MDS, TAA, MMIO stale data,
    SRBDS, SRSO, …) leak data through microarchitectural state the architectural
    ISA gives software no way to scrub. A **microcode update** re-defines the
    behavior of existing instructions or adds new model-specific registers so a
    *software-reachable* primitive exists:

    - For MDS the microcode makes the otherwise-obsolete **`VERW`** instruction
      *clear the affected CPU buffers*, so the kernel can flush them on return to
      userspace and on guest entry.
    - For SRSO the microcode **extends IBPB** so an Indirect Branch Prediction
      Barrier also covers the return-stack path the attack abuses.

    The invariant: microcode supplies the *mechanism*, the kernel supplies the
    *policy* (when to invoke it). The mitigation is only effective when **both**
    are present — which is why the kernel keys its mitigation selection on whether
    the CPU advertises the microcode feature (typically via CPUID/MSR bits). For
    MDS: "If a CPU is affected and the microcode is available, then the kernel
    enables the mitigation by default." Where the CPU is vulnerable but the
    microcode primitive is absent or not advertised, the kernel falls back to a
    *best-effort* mode and says so in sysfs.

## Walkthrough

**1. Check whether updated microcode is loaded.**

```text
$ grep microcode /proc/cpuinfo | head -1
microcode       : 0x...
$ dmesg | grep -i microcode
microcode: Microcode Update Driver: ...
microcode: updated early: 0x... -> 0x..., date = ...
```

**2. Read the per-vulnerability status — microcode presence is reported here.**

```text
$ grep -r . /sys/devices/system/cpu/vulnerabilities/
```

For MDS the kernel emits exact strings that distinguish the microcode states:

```text
Mitigation: Clear CPU buffers                       # microcode present, VERW clears buffers
Vulnerable: Clear CPU buffers attempted, no microcode   # best-effort, primitive missing
```

For SRSO the strings likewise flag missing microcode:

```text
$ cat /sys/devices/system/cpu/vulnerabilities/spec_rstack_overflow
Mitigation: Safe RET
# or, when the IBPB-extending patch is absent:
Vulnerable: No microcode
Vulnerable: Microcode, no safe RET
```

??? example "Interpreting the SRSO states"
    - `Vulnerable: No microcode` — the required IBPB-extending microcode patch is
      not loaded; the software mitigation cannot be fully effective.
    - `Vulnerable: Microcode, no safe RET` — the extended-IBPB microcode is
      applied, but the kernel-side "Safe RET" software protection is absent.
    - `Mitigation: Safe RET` — microcode **and** software combine; note that the
      microcode IBPB alone does not cover User→Kernel or Guest→Host transitions
      without the software piece.

!!! warning "Microcode is necessary, not sufficient"
    Loading microcode does not by itself mitigate these flaws — the kernel must
    still invoke the primitive at the right boundaries. Conversely, a kernel that
    *reports* a mitigation as active on a host whose microcode was never updated
    (e.g. stale firmware, no `intel-microcode`/`amd64-microcode` package) may be
    running best-effort only. Always confirm both the loaded microcode revision
    and the sysfs status.

## Detection

`/sys/devices/system/cpu/vulnerabilities/*` is the authoritative source: a
`no microcode` substring means the CPU lacks the firmware primitive. Pair it with
the loaded revision from `/proc/cpuinfo` and the early-load lines in `dmesg`.

## Mitigation

(*Operational guidance.*) Keep CPU microcode current via the OS vendor's
microcode package and/or a BIOS/UEFI update, and re-check the sysfs vulnerability
files after each kernel or microcode change. Microcode underpins related
mitigations such as [enhanced IBRS](enhanced-ibrs.md),
[IBPB](indirect-branch-prediction-barrier.md),
[L1D flush](l1d-cache-flush.md), [MDS buffer clear](mds-buffer-clear.md),
[MMIO stale-data clear](processor-mmio-stale-data-clear.md) and
[SRSO](srso-mitigation.md).

## References

- Linux kernel docs. *MDS — Microarchitectural Data Sampling.* —
  <https://docs.kernel.org/admin-guide/hw-vuln/mds.html>
- Linux kernel docs. *Speculative Return Stack Overflow (SRSO).* —
  <https://docs.kernel.org/admin-guide/hw-vuln/srso.html>
- Linux kernel docs. *Hardware vulnerabilities (index).* —
  <https://docs.kernel.org/admin-guide/hw-vuln/index.html>
