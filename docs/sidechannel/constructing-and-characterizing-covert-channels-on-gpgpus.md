# Constructing and Characterizing Covert Channels on GPGPUs

> Two co-resident GPU kernels communicate covertly by modulating contention on shared GPU resources (caches, functional units, memory), yielding high-bandwidth channels with no architected communication path.

## Mechanism

When two kernels (a sender and a receiver) are co-located on the same GPGPU — whether time-sliced or running concurrently via multi-process/MPS — they share microarchitectural resources: L1/L2 and constant caches, functional units (e.g. SFUs, integer/FP pipelines), atomic units, and global-memory bandwidth. The GPU isolates the *data* of distinct kernels but not their *contention* for these structures.

!!! note
    A covert channel needs only a property that the sender can deliberately change and the receiver can reliably observe. Here that property is **contention latency**: when the sender saturates a shared resource, the receiver's accesses to that same resource slow down measurably. The sender encodes a `1` by inducing heavy contention during a time slot and a `0` by staying idle; the receiver times its own probe operations and thresholds the result. The two parties never share an address or a clock — the GPU's massive thread-level parallelism makes the contention sharp and the channel fast. The invariant: co-residency on the same shared structure leaks information through timing, regardless of memory isolation.

## Walkthrough

A typical resource-contention channel proceeds slot by slot.

1. **Co-locate.** Launch the sender and receiver kernels so they share the target structure (same SM for L1/functional units; same GPU for L2/memory). Concurrent execution can be obtained via streams/MPS.
2. **Choose the contended resource.** Caches, functional units, atomic units, and global memory were each shown to carry an operational channel; they differ in bandwidth and noise.
3. **Encode (sender).** For each bit slot, either hammer the resource (transmit `1`) or idle (transmit `0`).
4. **Decode (receiver).** Repeatedly exercise the same resource and time the operations; high latency in a slot decodes to `1`, low latency to `0`.
5. **Synchronize.** Because there is no shared clock, sender and receiver agree on slot timing implicitly through GPU scheduling and self-clocking patterns, with thresholds chosen during a calibration phase.

??? example "Measured channels"
    The authors built operational versions of all the channels on three different NVIDIA GPGPUs. The strongest configurations reached **over 4 Mbps of error-free bandwidth**, which they report as the fastest known microarchitectural covert channel under realistic conditions at the time. Per-resource bandwidth and error rate vary: cache-based channels and functional-unit channels were among the highest, with reliability tuned by parallelism (number of thread blocks/warps) and threshold selection.

!!! warning
    Exact bandwidths depend on the specific NVIDIA GPU, the contended resource, and how many thread blocks/warps the sender uses to saturate it. Treat the >4 Mbps figure as the best demonstrated case, not a universal constant.

## Mitigation

Covert-channel capacity is reduced (not eliminated) by limiting either co-residency or the observability of contention:

- **Spatial/temporal partitioning** of SMs, caches, or memory bandwidth between distrusting kernels.
- **Stricter scheduling isolation** so a sender and receiver cannot reliably share a structure in the same time window.
- **Throttling / normalizing** per-kernel access rates to flatten the latency signal the receiver depends on.

## References

- [Constructing and Characterizing Covert Channels on GPGPUs — MICRO-50, 2017 (PDF)](https://www.cs.ucr.edu/~kkhas001/pubs/micro17-gpu.pdf)
- [Covert Channels on GPGPUs — IEEE CAL companion (PDF)](http://www.cs.ucr.edu/~nael/pubs/cal17.pdf)
- [ACM Digital Library entry](https://dl.acm.org/doi/10.1145/3123939.3124538)
