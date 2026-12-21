# Invalidate+Compare: A Timer-Free GPU Cache Attack Primitive

> A GPU L2 cache side-channel primitive that infers a victim's cache footprint **without any timer**, by invalidating cached lines and comparing the architectural result of re-reads — sidestepping timer-removal defenses on NVIDIA Ampere and Ada Lovelace GPUs.

## Mechanism

!!! note
    Classic GPU cache attacks (see [./gpu-cache-side-channel-attack.md](gpu-cache-side-channel-attack.md))
    distinguish a cache **hit** from a **miss** by *measuring time*, so a natural
    defense is to degrade or remove high-resolution GPU timers. Invalidate+Compare
    breaks that assumption: the invariant it exploits is that a cache-line
    **invalidation** has an *architecturally observable* effect that depends on
    whether the line was resident and coherent. By invalidating a line and then
    comparing the **value/state** returned on subsequent access against an
    expected baseline — rather than timing the access — the attacker learns
    whether the victim had brought data into a shared L2 cache set. This makes
    contention in a monitored set observable **without a clock**, so timer-based
    countermeasures provide no protection. As with [./prime-probe.md](prime-probe.md),
    the channel is set-contention in shared cache; the novelty is the timer-free
    *readout*.

## Walkthrough

High-level, drawn from the USENIX Security 2024 paper and project repository.

1. **Reverse-engineer the cache.** Characterize the target GPU's L2 cache
   geometry and replacement policy, and build **eviction sets** that map to
   specific cache sets the victim will contend in.

2. **Establish the timer-free readout.** Use the GPU's cache-line invalidation
   capability so that the outcome of a controlled re-access reflects residency
   *without* reading a cycle counter — the "compare" step replaces the
   conventional timed reload.

```text
prepare set  ->  victim runs (may touch monitored set)  ->
invalidate monitored lines  ->  compare re-read result  ->  hit/miss inferred
```

3. **Measure contention intensity.** Repeating across monitored L2 sets yields a
   trace of which sets the victim touched and how heavily — the side-channel
   signal.

4. **End-to-end attacks demonstrated.** The authors report a **website
   fingerprinting** attack (classifying pages from GPU-rendering cache
   contention) and an attack **inferring keystrokes on a virtual keyboard**,
   both on modern NVIDIA Ampere and Ada Lovelace parts.

??? example "Reported scope (USENIX Sec '24)"
    ```
    Primitive: Invalidate+Compare (timer-free GPU L2 cache channel)
    Targets:   NVIDIA Ampere, Ada Lovelace GPUs
    Demos:     website fingerprinting; virtual-keyboard keystroke inference
    Note:      built on hardware cache contention, not a GPU-driver software bug
    ```

!!! warning
    Because the channel rests on **hardware** cache behavior rather than a driver
    flaw, and does not depend on a timer, the usual mitigations (patch the driver,
    coarsen the clock) are ineffective against the readout itself.

## Detection

- Defensive visibility into GPU microarchitectural state from the host is
  limited; treat this as **hard to detect at runtime**.
- Hunt for **co-residency risk** rather than the attack: untrusted GPU workloads
  (WebGPU/compute kernels) sharing a physical GPU with sensitive rendering or
  inference (see [./webgpu-spy.md](webgpu-spy.md)).
- Anomalous, repetitive GPU compute kernels that perform tight
  fill/invalidate/compare loops over structured address strides are a behavioral
  red flag in monitored compute environments.

## Mitigation

- **Isolate** sensitive GPU work from untrusted code: avoid sharing a physical
  GPU/L2 between mutually-distrusting tenants; prefer per-tenant GPUs or strict
  spatial partitioning (e.g., MIG-style partitioning) where available.
- Do **not** rely on timer coarsening/removal — this primitive is timer-free by
  design.
- Constant-cache-footprint or padded implementations for secret-dependent GPU
  kernels reduce the exploitable contention signal.
- Restrict untrusted browser GPU access (WebGPU) on multi-tenant or shared
  systems where feasible.

## References

- [Invalidate+Compare: A Timer-Free GPU Cache Attack Primitive (USENIX Security 2024)](https://www.usenix.org/conference/usenixsecurity24/presentation/zhang-zhenkai)
- [Paper PDF (USENIX)](https://www.usenix.org/system/files/usenixsecurity24-zhang-zhenkai.pdf)
- [Artifact repository (GitHub: 0x5ec1ab/invalidate-compare)](https://github.com/0x5ec1ab/invalidate-compare)
