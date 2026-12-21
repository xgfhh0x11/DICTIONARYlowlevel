# Generic and Automated Drive-by GPU Cache Attacks from the Browser
> Self-configuring eviction-set primitives built inside WebGPU compute shaders turn an ordinary web page into a GPU cache side-channel platform, leaking keystroke timings and AES keys with no native code.

## Mechanism

!!! note "Bug class: untrusted browser code reaches a shared, un-partitioned GPU cache"
    Modern GPUs expose a deep cache hierarchy (per-SM/CU L1, shared L2) that is **not partitioned per security domain**. WebGPU was designed to give web pages portable, low-overhead access to general-purpose GPU compute (compute shaders) for graphics and ML workloads. The security boundary that breaks here is the assumption that a sandboxed, memory-safe browser API cannot observe *physical* microarchitectural state.

    The paper shows that even from inside the WebGPU sandbox — without native code, pointers, or `clflush` — an attacker can:

    1. Allocate GPU buffers and dispatch compute shaders that **measure their own memory-access latency** using GPU-side timing (atomics / loop-counter timers), since fine-grained `performance.now()` is throttled.
    2. Build **eviction sets**: groups of addresses that collide in the same cache set, so that touching them evicts a victim line. Because the GPU's set-mapping and slice functions are undocumented and vary by vendor/generation, the sets must be discovered empirically.
    3. Use those sets as a Prime+Probe / Evict+Reload style channel against co-resident GPU work (another tab, a system service, or a GPU compute service).

    The novel invariant they exploit is **parallelism**: the eviction-set construction itself is run as a massively parallel GPU kernel, so the otherwise-slow group-reduction search becomes fast and **self-configuring** across hardware. This makes the attack *generic* (11 GPUs, 5 generations, 2 vendors) and *automated* (no per-device tuning), i.e. truly drive-by.

## Walkthrough

??? example "High-level conceptual flow (from the AsiaCCS 2024 paper)"
    Logical steps only — no exploit code:

    1. **Timer construction.** Native high-res timers are unavailable, so a compute shader spins a counter or uses GPU atomics to derive a monotonic clock with enough resolution to distinguish a cache hit from a miss.

    2. **Parallel eviction-set discovery.** Dispatch a kernel over many candidate addresses. Each GPU thread group measures access latency to a target while toggling other candidates in/out, reducing the candidate pool to a minimal set that reliably evicts the target line. The reduction runs in parallel across the GPU.

    ```text
    dispatch( find_eviction_set ):
        for each candidate group in parallel:
            measure latency(target)            # GPU-side timer
            if removing group keeps eviction -> drop group
        emit minimal congruent set
    ```

    3. **Channel operation.** With eviction sets in hand, run Prime+Probe: prime the set, let the victim run, probe and time. A slowed probe means the victim touched a congruent line.

    4. **End-to-end demos.**
       - *Inter-keystroke timing:* observe cache activity correlated with the browser/OS handling keystrokes; reported F1 scores of ~82-98% on NVIDIA.
       - *GPU AES service:* a generic, set-agnostic attack against a GPU-based AES encryption service recovered a full AES key in roughly 6 minutes.

## Detection

- **Browser/GPU telemetry:** anomalous WebGPU usage from a page with no graphics rationale — long-running compute-shader dispatches, tight self-timing loops, repeated allocation of many small same-stride buffers.
- **GPU performance counters (vendor tooling):** sustained, unusually high L2 miss/eviction rates and atomic-op throughput from a browser process during otherwise idle periods.
- **Behavioral:** background tab consuming continuous GPU compute; correlation of GPU activity spikes with user input events.
- No EDR signature exists specifically; detection is heuristic and telemetry-based.

## Mitigation

- **Browser hardening:** WebGPU is gated behind site permission/origin policies in shipping browsers; restrict or disable WebGPU for untrusted origins.
- **Timer coarsening / jitter:** keep GPU-derived timing primitives from being precise enough to separate hit/miss; browsers already throttle `performance.now()` and add jitter.
- **Site isolation:** ensure cross-origin GPU work cannot share a process/context with a sensitive victim.
- **Avoid GPU crypto with secret-dependent memory access** for services reachable by untrusted GPU tenants; use constant-access implementations.
- **Cache partitioning** (where the GPU/driver supports it) to separate domains.

## References

- [Generic and Automated Drive-by GPU Cache Attacks from the Browser — AsiaCCS 2024 (ACM DL)](https://doi.org/10.1145/3634737.3656283)
- [Paper PDF (gruss.cc)](https://gruss.cc/files/WebGPUAttacks.pdf)
- [TU Graz publication page](https://graz.elsevierpure.com/en/publications/generic-and-automated-drive-by-gpu-cache-attacks-from-the-browser)
- [HAL open archive record](https://hal.science/hal-04613708v1)
