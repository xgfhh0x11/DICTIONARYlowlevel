# Spectre Variant 4 (Speculative Store Bypass) on Arm

> Arm cores can speculatively forward a stale value to a load before an older, address-overlapping store resolves, transiently exposing data the store would have overwritten (CVE-2018-3639).

## Mechanism

!!! note "Bug class / invariant crossed"
    To extract memory-level parallelism, an Arm core may execute a load
    speculatively **before it has resolved whether an older in-flight store
    writes the same address** (a memory disambiguation prediction). When the
    predictor guesses "no alias," the load reads the *old* memory contents
    instead of the not-yet-committed store value, and dependent instructions
    execute transiently on that stale data. The invariant broken is
    **store-to-load ordering / data hazard correctness under speculation**: a
    program that relies on a prior store to sanitize, mask, or relocate a value
    can have its older, secret-bearing memory image consumed during the
    transient window. As with other Spectre variants, architectural state is
    rolled back when the misprediction resolves, but the transient computation
    leaves a microarchitectural footprint that an attacker reads out. This is
    especially relevant in language runtimes and sandboxes where a bounds
    pointer or type tag is written just before use.

## Walkthrough

High-level, from the Arm whitepaper and the arm64 SSBD kernel mitigation
series (LWN).

??? example "Conceptual reproduction"
    1. **Set up the disambiguation hazard.** Arrange a store to a slot followed
       by a load of the same slot, where the store is delayed (e.g. through a
       slow-to-resolve address computation) and the slot previously held a
       secret-derived value.
    2. **Mistrain / exploit prediction.** The core predicts the load does not
       alias the pending store and forwards the **stale** prior contents.
    3. **Transient leak gadget.** Dependent instructions use the stale value to
       index a probe array during the speculation window.
    4. **Recover.** Read the probe array via a cache-timing channel
       (see [Flush+Reload](flush-reload.md) / [Prime+Probe](prime-probe.md)) to
       infer the leaked value before the pipeline squashes the transient path.

## Detection

!!! warning "Signals are indirect"
    - **Exposure inventory:** on Linux read
      `/sys/devices/system/cpu/vulnerabilities/spec_store_bypass` to see whether
      the core is vulnerable and the mitigation state.
    - **Firmware probing:** watch for `SMCCC_ARCH_WORKAROUND_2` feature
      discovery / toggling calls, indicating dynamic SSBD handling on entry/exit.
    - **prctl activity:** processes opting in via `PR_SPEC_STORE_BYPASS` may be
      audited; absence of opt-in on JITs/sandboxes is a hardening gap.
    - PMU memory-ordering machine-clear / nuke counters spiking around a
      victim's tight store-then-load loops can hint at exploitation, but are
      not specific. No single transient leak is logged architecturally.

## Mitigation

- **PSTATE.SSBS (Speculative Store Bypass Safe).** An Armv8.5 feature
  (implementable on earlier cores) that, when clear, disables the unsafe store
  bypass; `SCTLR_ELx.DSSBS` controls the default applied on kernel entry.
- **Firmware SSBD toggle.** `SMCCC_ARCH_WORKAROUND_2` enables/disables the
  mitigation per-PE; the kernel can drive it dynamically on EL0↔EL1
  transitions, or firmware may set a static "chicken bit" on affected cores.
- **Per-process control.** `prctl(PR_SET_SPECULATION_CTRL, ...)` lets sensitive
  tasks (JITs, browsers, sandboxes) opt in, mirroring the x86 SSBD interface
  (see [Speculative Store Bypass Disable](../mitigation/speculative-store-bypass-disable.md)).
- Keep firmware, hypervisor, and kernel updated; verify status via the sysfs
  file above and enable mitigation for any runtime that executes untrusted code.

## References

- [Arm — Cache Speculation Side-channels whitepaper (v2.5, June 2020)](https://documentation-service.arm.com/static/61f904cafa8173727a1b7286?token=)
- [LWN — arm64 SSBD (aka Spectre-v4) mitigation](https://lwn.net/Articles/755211/)
- [Linux kernel — Spectre Side Channels documentation](https://docs.kernel.org/admin-guide/hw-vuln/spectre.html)
