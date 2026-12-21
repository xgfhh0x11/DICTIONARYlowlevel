# WebGPU-SPY

> A GPU cache side-channel mounted entirely from the browser, using WebGPU compute shaders to build a high-resolution timer and a cache attack on an integrated GPU, enabling website fingerprinting.

## Mechanism

!!! note "The invariant"
    Browser side channels traditionally fight a losing battle against timer-coarsening defenses: after Spectre, browsers reduced `performance.now()` resolution and disabled `SharedArrayBuffer` by default, denying JavaScript a sharp clock. WebGPU-SPY (Ferguson, Wilson, Naghibijouybari, ASIA CCS 2024) sidesteps this by moving the whole attack onto the GPU. WebGPU exposes general-purpose **compute shaders** to web content; the GPU's massive parallelism is itself a clock — by launching many concurrent threads and observing how their progress diverges, the attacker builds a high-resolution timing primitive *without* a CPU timer. With that clock, the attack runs a cache side-channel against the **integrated GPU's cache hierarchy** on Intel iGPUs, spying on the victim's activity on the GPU graphics/rendering stack from the attacker's compute stack — two domains sharing the same physical GPU cache. The invariant is the same as any cache attack: contention for a shared, finite cache resource turns a victim's secret-dependent memory behavior into an attacker-observable timing signal — only here the timer and the cache both live on the GPU, outside the reach of CPU-timer mitigations.

## Walkthrough

Conceptual reconstruction of the paper's approach; not a working exploit.

1. **Request a WebGPU device.** Web content negotiates GPU access through the standard API:

   ```js
   const adapter = await navigator.gpu.requestAdapter();
   const device  = await adapter.requestDevice();
   ```

2. **Build a GPU-resident timer.** Rather than `performance.now()`, dispatch a compute shader that exploits the GPU's inherent parallelism so that relative thread progress yields a high-resolution clock entirely on the GPU.

3. **Run the cache attack from a compute shader.** A WGSL compute kernel primes the integrated GPU cache and re-times its accesses to detect eviction caused by the victim's rendering workload:

   ```wgsl
   @compute @workgroup_size(64)
   fn probe(@builtin(global_invocation_id) gid: vec3<u32>) {
     // prime then re-access GPU cache lines; divergence in completion
     // order over many threads encodes contention from the victim's
     // graphics-stack activity.
   }
   ```

4. **Collect traces and classify.** The contention trace captured while a page renders is fed to a classifier for website fingerprinting.

!!! warning
    The attack requires only that the victim browser expose WebGPU and share an integrated GPU between the rendering stack and untrusted compute. It needs no CPU high-resolution timer, so timer-coarsening mitigations adopted after Spectre do not stop it.

??? example "Expected behavior"
    ```
    GPU cache trace while a target site renders
      -> per-site contention signature
    classifier over top-100 websites: ~90% precision (fingerprinting)
    ```

## Detection

The attack is browser-internal and leaves no privileged footprint; there is no robust runtime detector. Defensive signals are limited to flagging untrusted pages that dispatch unusually intensive WebGPU compute alongside rendering.

## Mitigation

- Restrict or gate WebGPU compute access (permission prompts, isolation per origin) and degrade the GPU-resident timing primitive.
- GPU cache partitioning / isolation between rendering and untrusted compute domains.
- Related defensive context: [gpu-cache-side-channel-attack](gpu-cache-side-channel-attack.md), [javascript-prime-probe](javascript-prime-probe.md), [website-fingerprinting](website-fingerprinting.md), [cache-occupancy-channel](cache-occupancy-channel.md).

## References

- [WebGPU-SPY: Finding Fingerprints in the Sandbox through GPU Cache Attacks (arXiv:2401.04349)](https://arxiv.org/abs/2401.04349)
- [WebGPU-SPY — ACM ASIA CCS 2024](https://dl.acm.org/doi/10.1145/3634737.3637648)
