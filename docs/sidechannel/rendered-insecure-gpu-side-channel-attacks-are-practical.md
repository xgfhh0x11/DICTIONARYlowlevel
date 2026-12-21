# Rendered Insecure: GPU Side Channel Attacks are Practical

> CCS 2018 work showing that a spy sharing an Nvidia GPU with a victim can fingerprint websites, recover keystroke timing, and reconstruct a neural-network structure by measuring contention through GPU memory-allocation APIs, performance counters, and timing.

## Mechanism

!!! note "Why the boundary breaks"
    GPUs are shared at fine granularity: OpenGL/WebGL dispatch work at the
    granularity of a *frame* and CUDA kernels can be co-scheduled when resources
    allow. The security invariant that breaks is **performance isolation between
    co-located GPU workloads** — the GPU exposes measurement interfaces and
    contention effects that let one context infer another's behavior.

    The attack has the classic side-channel structure:

    - **Co-location:** the spy schedules its own GPU work so it executes
      concurrently with (graphics stack) or interleaved with (graphics+compute)
      the victim, sharing SMs, caches, memory bandwidth, and functional units.
    - **Contention / measurement primitives:** the paper identifies three usable
      leakage sources — (1) **memory-allocation APIs** that reveal the victim's
      allocation footprint over time, (2) **GPU hardware performance counters**
      readable from user space, and (3) **timing** of the spy's own work, which
      slows under victim contention.
    - **Inference:** the time series of counter/allocation/timing samples is fed
      to a classifier to recover the victim's secret-dependent behavior.

    Crucially this is **not** a CPU-style Prime+Probe: the paper notes that with
    thousands of concurrent threads and small shared caches, correlating cache
    accesses to a specific victim thread is effectively impossible — so the leak
    is built from *aggregate contention and exposed APIs* instead. Compare with
    GPU covert channels in
    [Constructing and Characterizing Covert Channels on GPGPUs](constructing-and-characterizing-covert-channels-on-gpgpus.md).

## Walkthrough

From the public CCS 2018 paper, three end-to-end attacks are demonstrated:

1. **Website fingerprinting (graphics stack):** an OpenGL spy samples GPU
   performance counters / memory-allocation events while the victim browser
   renders pages via WebGL. Each site produces a characteristic GPU activity
   signature; a classifier maps signatures to URLs with high accuracy. The same
   channel tracks *intra-site* user activity and recovers **keystroke timing** for
   a password text box.
2. **Neural-network model extraction (compute stack):** a CUDA spy co-located with
   a victim CUDA inference workload reads performance counters to infer the
   network's internal structure (layer counts/sizes), illustrating a cloud threat.
   Compare [Leaky DNN](leaky-dnn-stealing-deep-learning-model-secret-with-gpu.md).
3. The authors reverse-engineer Nvidia scheduling/co-location parameters across
   several GPU generations to make the spy reliably co-resident.

```text
// Conceptual graphics-stack spy loop (not a working exploit)
loop:
  launch_small_opengl_kernel()        // create measurable contention
  s = read_perf_counter() ; a = read_alloc_api() ; t = measure_time()
  record(s, a, t)
=> feed recorded time-series to a classifier -> website / keystroke / model
```

??? example "Representative leakage signal (conceptual)"
    ```text
    site A: counter pattern P_A  (render bursts + alloc spikes)
    site B: counter pattern P_B
    classifier separates A vs B with high accuracy
    ```

!!! warning
    WebGL alone (pure JavaScript in the browser) did **not** expose the measurement
    APIs needed for leakage at the time; the practical desktop attacks require an
    installed OpenGL/CUDA spy process co-located with the victim.

## Detection

- Monitor for **unprivileged processes reading GPU hardware performance counters**
  at high frequency (e.g. CUPTI / NVML / driver perfmon access) while a sensitive
  GPU workload runs — legitimate apps rarely poll counters in a tight loop.
- Watch for spy-like GPU jobs that repeatedly launch tiny kernels purely to create
  and time contention (anomalous launch-rate vs. compute-work ratio).
- Telemetry on memory-allocation API call rates from non-rendering processes
  during a victim's rendering/inference activity.

## Mitigation

- Nvidia's response (per the paper's disclosure) was to let administrators
  **disable user-space access to GPU performance counters**; modern drivers gate
  profiling-counter access behind a privileged flag by default.
- **Limit the rate or precision** of the leaking APIs (memory-allocation queries,
  counters, timers) to interfere with measurement accuracy.
- Avoid **co-location** of untrusted and sensitive GPU workloads: exclusive GPU
  allocation, MPS/MIG-style spatial partitioning, or temporal isolation.

## References

- [Rendered Insecure: GPU Side Channel Attacks are Practical (CCS 2018 PDF)](https://www.cs.ucr.edu/~nael/pubs/ccs18.pdf)
- [ACM Digital Library — Rendered Insecure (CCS '18)](https://dl.acm.org/doi/10.1145/3243734.3243831)
