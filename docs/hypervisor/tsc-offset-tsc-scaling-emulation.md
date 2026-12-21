# TSC offset / TSC scaling emulation (timing spoofing)

> Virtualizing the guest's time-stamp counter: the VMCS/VMCB carries a 64-bit TSC-offset (and optional TSC-multiplier) that the CPU applies to `RDTSC`/`RDTSCP` without exiting, letting a hypervisor present a consistent — or deliberately spoofed — guest clock.

## Mechanism

!!! note
    `RDTSC` reads the CPU time-stamp counter. Under virtualization the guest must see
    a coherent TSC across migration and across VM-exits, and a stealth hypervisor may
    want to *hide* the cost of those exits. The invariant: with the **"RDTSC exiting"**
    control off and **"use TSC offsetting"** on, the CPU returns `host_TSC + TSC_OFFSET`
    (a 64-bit VMCS field) for guest `RDTSC`/`RDTSCP` **without a VM-exit**; if TSC
    scaling is supported, the value is first multiplied by the 64-bit **TSC-multiplier**
    then offset (`host_TSC * mult + offset`). Because the adjustment is in hardware,
    the guest cannot time the offset itself. The detection-evasion angle: a real
    VM-exit costs ~1,200–2,000+ cycles; by nudging `TSC_OFFSET` a hypervisor can make a
    `CPUID`-triggered exit *appear* to the guest's next `RDTSC` as a near-native ~200–400
    cycle event — but cumulative fudging breaks monotonicity (watchdog timeouts), which
    is the fundamental limit of this spoofing.

## Walkthrough

Public references: Intel SDM Vol. 3C (TSC-offset / TSC-multiplier execution
controls) and the KVM x86 timekeeping documentation. Conceptual use:

1. **Choose the policy.** With `RDTSC exiting = 0` and `use TSC offsetting = 1`,
   program the VMCS **TSC-offset** so the guest sees `host_TSC + offset`.
2. **Scaling (optional).** If the part supports TSC scaling, set the **TSC-multiplier**
   so the guest TSC frequency matches a target (used across hosts of different
   frequency for migration). The guest reads `host_TSC * mult + offset`.
3. **Stealth variant ("trap next RDTSC").** A hypervisor that *does* intercept some
   exits (e.g. `CPUID`) can intercept only the single `RDTSC` immediately following the
   `CPUID` exit and return a value consistent with native timing, instead of permanently
   skewing `TSC_OFFSET` (which would desync the clock).
4. On VM-entry the hardware applies offset/scale automatically; guest `RDTSC` never
   exits.

Expected observable: a guest measuring `CPUID` latency with `RDTSC` sees near-native
cycles under a well-tuned offset, versus the raw multi-thousand-cycle exit cost
without it.

!!! warning
    Dual-use: legitimate (migration/time coherence) and evasive (hiding a hypervisor
    from timing detection). Documented for the mechanism.

## Detection

- Cross-clock comparison: time `CPUID`/`RDTSC` against an *independent* reference
  (HPET, ACPI PM timer, wall-clock, or another core) — offset spoofing skews the TSC
  relative to those, and forced TSC monotonicity vs an external clock reveals
  tampering. This is the basis of
  [VM-exit latency fingerprinting](vm-exit-latency-fingerprinting.md) and
  [RDTSC timing detection](rdtsc-timing-detection.md).
- Statistical: spoofed timings show implausibly low variance / clamping.

## Mitigation

- Defenders relying on timing should not trust the TSC alone; cross-check multiple
  independent timers and use exit-count telemetry from the VMM rather than guest
  timing.
- Operators: pin TSC frequency and use hardware TSC scaling for migration so legitimate
  offsetting is stable and auditable.

## References

- Intel 64 and IA-32 Architectures SDM, Vol. 3C — TSC-offset / TSC-multiplier VM-execution controls: https://cdrdv2-public.intel.com/825750/326019-sdm-vol-3c.pdf
- The Linux Kernel — Timekeeping Virtualization for x86 (KVM): https://docs.kernel.org/virt/kvm/x86/timekeeping.html
