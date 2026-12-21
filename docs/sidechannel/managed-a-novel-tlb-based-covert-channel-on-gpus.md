# (Mis)managed: A Novel TLB-based Covert Channel on GPUs

> Programmability features (Unified Virtual Memory and Multi-Process Service) on NVIDIA GPUs let two co-resident processes leak data through contention on the GPU's shared TLB hierarchy.

## Mechanism

!!! note "Why it works"
    Modern GPUs expose two features that improve programmability but break process
    isolation. **Unified Virtual Memory (UVM)** gives the GPU a demand-paged, CPU-like
    virtual address space backed by a hardware TLB hierarchy. **Multi-Process Service
    (MPS)** lets independent processes run *concurrently* on the same GPU by funneling
    their kernels through a shared context, so their address translations share the same
    physical TLB structures.

    The authors reverse-engineered this hierarchy and found a **multi-level TLB with
    coalesced entries** (one entry covering several contiguous pages). Because a *sender*
    and a *receiver* process share these TLB structures, the sender can deterministically
    **evict** the receiver's translations by touching enough distinct pages to fill the
    shared set. The receiver then *times* its own translations: a fast translation means
    "my entry survived" (bit 0), a slow translation (a TLB miss / page-walk) means "the
    sender evicted me" (bit 1). This is a classic eviction/contention timing channel, but
    built on the GPU MMU rather than a data cache. MPS's concurrency is what makes it a
    *practical* channel — without it the two processes are time-sliced and cannot contend
    in real time.

## Walkthrough

The covert channel follows the standard sender/receiver eviction-set protocol, mapped onto
the GPU TLB.

1. **Characterize the TLB.** Allocate UVM buffers of increasing size and time strided
   accesses on the GPU. The point where access latency jumps reveals each TLB level's
   capacity, associativity, and the page-coalescing factor. This builds the eviction set
   (the set of pages whose translations collide with the victim's).

2. **Establish co-residency via MPS.** Launch both the sender and receiver under the MPS
   control daemon so they execute concurrently and share the TLB:

   ```bash
   # start the Multi-Process Service control daemon
   nvidia-cuda-mps-control -d
   # both processes now share one GPU context / TLB hierarchy
   ./covert_sender &
   ./covert_receiver
   ```

3. **Transmit.** To send a `1`, the sender accesses its eviction set (filling the shared
   TLB sets and knocking out the receiver's entries). To send a `0`, it stays idle.

4. **Receive.** Each interval the receiver re-touches its own pages and times the
   translations; high latency decodes to `1`, low latency to `0`.

??? example "Conceptual receiver timing loop (CUDA-style)"
    ```c
    // receiver: time a translation that the sender may have evicted
    __global__ void probe(uint64_t *page, uint64_t *out) {
        uint64_t t0 = clock64();
        volatile uint64_t v = *page;   // TLB hit -> fast, TLB miss -> slow page walk
        uint64_t t1 = clock64();
        *out = t1 - t0;                 // large delta == sender evicted us == bit '1'
    }
    ```

!!! warning "Reproducibility caveats"
    The TLB geometry, coalescing factor, and exact eviction sets are specific to the GPU
    architecture the authors characterized; numbers do not transfer directly across NVIDIA
    generations. The authors report that MPS substantially increases channel bandwidth
    (roughly 40x in their measurements) versus the non-MPS baseline, and demonstrate the
    channel exfiltrating data from a GPU-accelerated database application. Concrete bit
    rates are architecture-dependent and should be taken from the paper for the exact GPU
    used rather than assumed.

## Detection

Monitor for unexpected use of MPS in multi-tenant GPU deployments, and for processes that
perform large strided UVM allocations whose only purpose appears to be TLB stressing.
Performance counters that expose GPU TLB miss rates can reveal the periodic eviction
pattern characteristic of the channel.

## Mitigation

- **Disable MPS** (or do not co-schedule mutually distrusting tenants under one MPS
  context); without concurrent execution the real-time contention channel collapses.
- **Partition the GPU** so distrusting workloads do not share TLB structures (e.g.,
  spatial partitioning / per-tenant contexts).
- Treat UVM + MPS the way CPU SMT is treated for confidential workloads: avoid sharing
  microarchitectural translation state across security domains.

## References

- [Project page: (Mis)managed: A Novel TLB-based Covert Channel on GPUs — Vinod Ganapathy / IISc](https://www.csa.iisc.ac.in/~vg/papers/asiaccs2021/)
- [Paper PDF (AsiaCCS 2021)](https://www.csa.iisc.ac.in/~vg/papers/asiaccs2021/asiaccs2021.pdf)
