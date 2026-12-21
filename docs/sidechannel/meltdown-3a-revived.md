# Meltdown 3a Revived
> Transiently reading privileged system registers (Meltdown-CPL-REG / Variant 3a, CVE-2018-3640) and showing the leak survives vendor mitigations on modern CPUs, re-enabling counter-based attacks.

## Mechanism

!!! note "The invariant that is broken"
    System registers such as model-specific registers (MSRs) and performance counters carry a privilege requirement: an unprivileged (CPL 3 / EL0) instruction that names them with `rdmsr`/`rdpmc` (or the ARM equivalent) must fault before any value is returned. Variant 3a / Rogue System Register Read (CVE-2018-3640) breaks this because the read can execute **transiently** — the register value is forwarded into out-of-order execution before the privilege check retires and rolls the instruction back. During that transient window the value can be encoded into microarchitectural state (a cache line, a counter) and then recovered via a side channel. The "Reviving Meltdown 3a" research (ESORICS 2023) re-examined this class as **Meltdown-CPL-REG** and showed the impact is broader and more CPU-dependent than originally documented.

## Walkthrough

High-level, drawn from the public CVE-2018-3640 advisory and the "Reviving Meltdown 3a" paper:

1. **Transient privileged read.** The attacker issues a designated read of a privileged register (e.g. `rdmsr`) under conditions where the result is consumed speculatively/transiently before the fault is delivered.
2. **Encode before rollback.** The transiently-read value indexes a probe structure so that one cache line (out of many) is brought into cache, leaving a microarchitectural footprint after the architectural rollback.
3. **Decode via side channel.** A timing channel (e.g. cache reload timing) recovers which line was touched, reconstructing the register contents bit by bit.

    ??? example "Conceptual leak shape (fragment only)"
        ```text
        transient: value = read_privileged_register()   ; rolled back
        transient: touch probe[value]                    ; leaves cache trace
        later:     measure probe[i] access times         ; recover value
        ```
        Only the logical shape is shown; no working primitive, offsets, or measurement loop are reproduced.

4. **CounterLeak.** The paper introduces a primitive called *CounterLeak* and shows that even with up-to-date patches, leaking register/counter state re-enables performance-counter-based attacks on cryptographic algorithms, breaking KASLR, and mounting Spectre attacks.

!!! warning "Mitigations are not uniform"
    The researchers report that the newest Intel CPUs appeared unaffected by Meltdown-CPL-REG, yet then-current AMD CPUs (Zen 3+) remained affected — so a blanket "patched" assumption is unsafe. See also the broader sampling-style leakage in [microarchitectural data sampling](microarchitectural-data-sampling.md).

## Detection

- **Telemetry for register reads.** Unprivileged code attempting `rdmsr`/`rdpmc` or restricted system-register reads is highly anomalous; trap-and-log such accesses where the OS can.
- **Performance-counter access policy.** Monitor for userspace enabling/sampling performance counters in tight loops paired with cache-timing measurement — the CounterLeak pattern.
- **Side-channel signatures.** As with other transient-execution leaks, look for high-rate, structured cache-probe activity (flush/reload or prime/probe loops) following faulting instructions.

## Mitigation

- **Microcode / vendor updates.** CVE-2018-3640 is addressed by CPU microcode updates from Intel and Arm; apply current platform firmware.
- **Restrict register exposure.** Disable or gate unprivileged performance-counter access (e.g. tighten `perf_event_paranoid`-style policies) so leaked counters cannot be exploited even if the transient read succeeds.
- **Re-verify on AMD.** Because Zen 3+ remained affected, do not assume mitigation by patch level alone; validate with current tooling on the specific microarchitecture.
- **Defense-in-depth.** Combine with KASLR-strengthening and Spectre mitigations, since the paper shows register leakage feeds those attacks. Compare with the canonical [Meltdown-US](meltdown-us.md).

## References

- [Intel: Rogue System Register Read / CVE-2018-3640 / INTEL-SA-00115](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/advisory-guidance/rogue-system-register-read.html)
- [Reviving Meltdown 3a (ESORICS 2023, arXiv:2310.04192)](https://arxiv.org/abs/2310.04192)
- [Reviving Meltdown 3a (author PDF, misc0110.net)](https://misc0110.net/files/meltdown3a_esorics23.pdf)
