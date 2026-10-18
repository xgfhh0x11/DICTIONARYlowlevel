# MDS buffer clear (VERW)

> Repurposes the obsolete `VERW` instruction (plus a microcode update) to overwrite the CPU's internal data buffers on privilege transitions, closing the Microarchitectural Data Sampling leak.

## Mechanism

!!! note
    MDS (Microarchitectural Data Sampling) lets unprivileged code
    speculatively read stale data left in small internal CPU buffers — the
    store buffer (CVE-2018-12126, MSBDS), the fill buffer (CVE-2018-12130,
    MFBDS), and load ports (CVE-2018-12127, MLPDS), plus uncacheable-memory
    sampling (CVE-2019-11091, MDSUM). The invariant the defence restores:
    **no architecturally-stale microarchitectural buffer state may survive a
    transition to a less-privileged domain.** A microcode update gives the
    legacy `VERW` instruction (when its operand is a memory location) the side
    effect of overwriting those buffers, so software clears them right before
    returning to user space, entering a guest, or going idle. On SMT cores the
    buffers can be shared between sibling threads, so concurrent leakage may
    persist unless SMT is disabled.

The buffer-clear is the defence; the leak itself is the bug. Because the
buffers are *overwritten* rather than left for the attacker to sample, the
speculative forward returns clobbered data instead of secrets.

## Walkthrough

Enumeration: support for the clearing side effect is advertised by the
`MD_CLEAR` CPUID bit.

```text
CPUID.(EAX=07H,ECX=0):EDX[MD_CLEAR = 10] == 1
  -> VERW (mem operand) flushes microarchitectural buffers
```

The kernel performs the clear via the `CLEAR_CPU_BUFFERS` asm macro / 
`x86_clear_cpu_buffers()` (feature flag `X86_FEATURE_CLEAR_CPU_BUF`), invoked
on kernel→user, host→guest, and idle/C-state transitions.

Check status through sysfs:

```text
$ cat /sys/devices/system/cpu/vulnerabilities/mds
Mitigation: Clear CPU buffers; SMT vulnerable
```

Possible values include `Not affected`, `Vulnerable`, and
`Mitigation: Clear CPU buffers`, with an SMT qualifier (`SMT vulnerable`,
`SMT mitigated`, or `SMT disabled`) appended when relevant.

!!! warning
    `Mitigation: Clear CPU buffers; SMT vulnerable` means buffers are flushed
    on transitions but a sibling hyperthread can still sample concurrently.
    Full protection on affected SMT parts requires disabling SMT
    (`mds=full,nosmt`).

??? example "Boot-parameter modes and the vmwerv quirk"
    ```text
    mds=full        # clear buffers (default on affected CPUs)
    mds=full,nosmt  # also disable SMT
    mds=off         # disable the mitigation
    ```

    Kernel-internal mitigation states:

    ```text
    off     : mitigation disabled
    full    : CPU affected, MD_CLEAR advertised in CPUID
    vmwerv  : CPU affected, MD_CLEAR NOT advertised (guest on un-updated
              hypervisor) — kernel still issues VERW hoping it clears buffers
    ```

## Detection

`/sys/devices/system/cpu/vulnerabilities/mds` is the authoritative status
node. `Vulnerable` means no microcode/`MD_CLEAR` and no clearing is happening;
`Mitigation: Clear CPU buffers` confirms `VERW`-based clearing is active.

## Mitigation

Keep microcode updated so `MD_CLEAR` is advertised, run a kernel with
`X86_FEATURE_CLEAR_CPU_BUF`, and on affected parts consider `mds=full,nosmt`.
The same `VERW` clearing machinery is reused by related MDS-family
mitigations (TSX Asynchronous Abort, Processor MMIO stale-data clear); the
[L1D cache flush](l1d-cache-flush.md) covers a different (L1TF) buffer.

## References

- [MDS — Microarchitectural Data Sampling — The Linux Kernel documentation](https://docs.kernel.org/admin-guide/hw-vuln/mds.html)
- [Microarchitectural Data Sampling (MDS) mitigation — The Linux Kernel documentation](https://docs.kernel.org/arch/x86/mds.html)
