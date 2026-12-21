# RDTSC timing detection (rdtsc;cpuid;rdtsc delta)

> A guest measures the cycle cost of a forced VM-exit (e.g. CPUID) by bracketing it with RDTSC; the inflated delta versus native hardware reveals it is running under a hypervisor.

## Mechanism

!!! note
    `RDTSC` reads the processor's 64-bit Time-Stamp Counter (cycles since
    reset) into EDX:EAX. `CPUID` is an unconditional VM-exit on Intel VT-x /
    AMD-V: the hypervisor **cannot** disable interception of CPUID, so every
    guest CPUID transfers control to host code and back (world switch, VMCS/VMCB
    save+restore, decode, re-entry). `CPUID` is also serializing, which makes it
    a convenient fence that drains the pipeline so the two RDTSC reads bracket a
    well-defined event. On native hardware CPUID costs on the order of tens to
    ~100 cycles; under virtualization the VM-exit round trip typically adds
    hundreds to a couple thousand cycles. The guest never reads any host secret
    — it simply *times* the unavoidable exit, so the latency itself is the
    side channel that betrays the VMM.

## Walkthrough

1. Serialize-and-time idiom (x86-64): the leading CPUID drains prior work, then
   bracket the measured CPUID with RDTSC reads.

   ```asm
   xor     eax, eax
   cpuid                  ; warm up / serialize before timing
   rdtsc                  ; t0 -> edx:eax
   mov     esi, eax
   mov     eax, 0
   cpuid                  ; the instruction we are timing (forces VM-exit)
   rdtsc                  ; t1 -> edx:eax
   sub     eax, esi       ; delta = t1 - t0 (low 32 bits)
   ```

2. **Threshold logic:** repeat the measurement N times, take the minimum delta
   (robust to scheduling noise), and compare to a hardware baseline. A native
   CPUID min-delta is roughly tens–~100 cycles; a min-delta in the high
   hundreds to >1000 cycles indicates a forced VM-exit, i.e. a hypervisor.

   ```c
   if (min_delta > THRESHOLD /* e.g. ~500 cycles, tune per CPU */)
       running_under_hypervisor = 1;
   ```

!!! warning
    Raw TSC deltas are noisy: SMM interrupts, migrations, frequency scaling,
    and preemption all perturb single samples. Robust detectors use the minimum
    over many iterations and/or compare a VM-exiting instruction (CPUID) against
    a non-exiting baseline (e.g. a tight `nop`/`add` loop) rather than a single
    absolute threshold.

## Detection

How a defender / sandbox notices the guest probing:

- **CPUID-exit telemetry:** a guest emitting bursts of CPUID interleaved with
  RDTSC, especially the same leaf in a tight loop, is a classic timing-probe
  signature the VMM can log on each CPUID VM-exit.
- **RDTSC-exit sampling:** enable RDTSC exiting temporarily and observe a guest
  reading the TSC immediately before and after each CPUID.
- Correlate with other fingerprinting (`cpuid-hypervisor-present-bit-detection`,
  vendor-leaf probing) to classify evasive/sandbox-aware malware.

## Mitigation

How a hypervisor defeats the detection:

- **TSC offsetting / scaling:** program the VMCS TSC-offset (and TSC scaling
  ratio) so the guest-visible TSC advances as if no exit occurred — subtract
  the modeled exit cost from the counter the guest reads. See
  `tsc-offset-tsc-scaling-emulation`.
- **RDTSC exiting + fix-up:** intercept RDTSC/RDTSCP and return a smoothed
  value that hides per-exit latency (the kvm-rdtsc-hack approach injects a fake
  offset). Trade-off: RDTSC exiting itself adds overhead and can be detected.
- **Minimize exit cost:** keep CPUID handling lean so the residual delta stays
  near native; combine with consistent CPUID spoofing so timing and content
  agree.

!!! warning
    Because CPUID VM-exit cannot be disabled, timing evasion is best-effort: a
    determined guest comparing CPUID against a non-exiting baseline can still
    infer virtualization. TSC fix-ups raise the bar, they do not close it.

## References

- [Christian Rossow et al. — Detecting Hardware-Assisted Virtualization (DIMVA 2016)](https://www.christian-rossow.de/publications/detectvt-dimva2016.pdf)
- [cuckoo-modified issue #41 — rdtsc VM-exit timing detection](https://github.com/spender-sandbox/cuckoo-modified/issues/41)
