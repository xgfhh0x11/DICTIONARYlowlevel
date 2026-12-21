# GPU Cache Side-Channel Attack (Rendered Insecure)

> When a GPU is shared at fine granularity between a spy and a victim, the spy uses GPU performance counters / memory-resource tracking to monitor contention and leak the victim's activity — fingerprinting websites, inferring keystroke timing, and recovering crypto.

## Mechanism

!!! note "Why it works"
    GPUs are increasingly **shared** between concurrent contexts: a graphics
    workload (OpenGL/WebGL) and a compute workload (CUDA) can interleave on the
    same GPU, and the GPU exposes **performance counters** and resource-tracking
    APIs. The same contention principle that powers CPU cache attacks applies to
    GPU caches, memory, and functional units.

    The leak/transmit/decode invariant:

    - **Leak:** the spy executes its own GPU workload and reads **GPU performance
      counters** (cache hit/miss, memory utilization, functional-unit activity)
      or measures **contention-induced slowdown**. These counters reflect the
      **victim context's** GPU usage because the two share GPU caches and memory.
    - **Transmit/decode:** since GPU work is dispatched at the granularity of a
      **frame** (OpenGL/WebGL) or kernel, the spy interleaves its execution to
      sample the side effects of each victim frame, producing a time series.

    Different victim activities produce distinct GPU-resource signatures, so the
    trace classifies **which website is being rendered**, **user actions within
    it**, and even **per-keystroke timing** for a password field (rendered with
    GPU acceleration). A CUDA-based spy can additionally recover secret-dependent
    behavior from a co-resident CUDA victim.

## Walkthrough

The spy launches a probe kernel/draw and reads GPU counters each interval
(conceptual; counter APIs are vendor-specific, e.g. CUPTI/NVML or OpenGL timer
queries):

```cuda
// Conceptual GPU contention spy sampling a performance counter per interval.
for (;;) {
    launch_probe_kernel<<<grid, block>>>();   // contend for GPU cache / memory
    cudaDeviceSynchronize();
    uint64_t metric = read_gpu_counter(L2_CACHE_MISSES);  // victim-influenced
    record(metric);                            // build a contention time series
}
// Post-process: classify the trace -> website fingerprint / keystroke timing.
```

The recorded series is fed to a classifier (per-website templates / timing
models) to recover the victim's activity.

??? example "Expected trace (conceptual)"
    ```text
    per-frame GPU metric over time:
      website A render -> signature pattern A
      website B render -> signature pattern B
    keystroke events appear as spikes -> inter-keystroke timing
    ```

## Mitigation

- Restrict access to **GPU performance counters** from unprivileged / untrusted
  contexts (vendor driver policies now gate many counters).
- Avoid fine-grained GPU sharing across trust boundaries; serialize or partition
  GPU contexts; constant-time GPU crypto kernels.

## References

- [Rendered Insecure: GPU Side Channel Attacks are Practical (CCS 2018, paper PDF)](https://www.cs.ucr.edu/~nael/pubs/ccs18.pdf)
- [Rendered Insecure: GPU Side Channel Attacks are Practical — ACM DL](https://dl.acm.org/doi/10.1145/3243734.3243831)
