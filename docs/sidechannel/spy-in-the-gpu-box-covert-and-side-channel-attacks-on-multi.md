# Spy in the GPU-box: Covert and Side Channel Attacks on Multi-GPU Systems

> On NVIDIA DGX-style multi-GPU servers the discrete GPUs are joined by NVLink and PCIe and share a coherent memory fabric; the authors reverse-engineer the cache hierarchy and show an attacker on one GPU can deliberately contend the L2 cache of *another* GPU, yielding a cross-GPU covert channel (~3.95 MB/s) and a remote Prime+Probe side channel that fingerprints the victim GPU's workload.

## Mechanism

!!! note "Why one GPU can probe another GPU's L2"
    Dense ML/HPC servers (e.g. NVIDIA DGX) pack several discrete GPUs linked by
    a high-bandwidth custom interconnect (**NVLink**) plus PCIe, exposing a
    shared, partly coherent memory fabric so a kernel on GPU A can reference
    memory backed by GPU B. The security boundary that *should* separate two
    tenants pinned to different physical GPUs is undermined because remote
    accesses traverse and **allocate in the remote GPU's L2 cache**. By
    reverse-engineering the cache hierarchy and addressing, the authors build an
    eviction set on GPU B's L2 from code running on GPU A. The shared,
    finite L2 then behaves like any contended cache: a `spy` on GPU A that fills
    a target L2 region observes, through its own remote-access latency, whether
    a `victim` on GPU B touched the same sets. The leak is contention on a
    structure that crosses the inter-GPU link — a classic eviction channel
    lifted to the multi-GPU scale (compare [Prime+Probe](prime-probe.md) and the
    [cache occupancy channel](cache-occupancy-channel.md)).

## Walkthrough

??? example "Cross-GPU contention, conceptually"
    1. **Reverse-engineer the hierarchy.** Determine the remote GPU's L2 size,
       associativity, and slice/set mapping by timing batches of remote loads
       over NVLink and watching where latency cliffs appear.
    2. **Build a remote eviction set.** From GPU A, assemble addresses that map
       to chosen L2 sets on GPU B.
    3. **Covert channel.** Two colluding processes encode bits as "heavily
       contend the agreed L2 sets" vs "stay idle"; the receiver reads the bit
       from its probe latency. Reported best bandwidth: **3.95 MB/s**.
    4. **Side channel.** A spy Prime+Probes GPU B's L2 and records the
       hit/miss timeline of an unwitting co-tenant, then classifies which
       application is running from its cache-access fingerprint with high
       accuracy.

!!! warning "Shared accelerators are a shared attack surface"
    Multi-tenant GPU clouds and HPC nodes treat distinct physical GPUs as
    isolation boundaries. A coherent inter-GPU interconnect quietly turns the
    remote L2 into a shared resource an attacker can measure.

## Detection

- **Interconnect telemetry.** NVLink/PCIe performance counters (e.g. via
  `nvidia-smi` / NVML / DCGM, NSight) showing sustained, patterned remote
  memory traffic between GPUs that belong to *different* tenants is anomalous —
  legitimate multi-GPU jobs usually issue bulk, structured transfers, not the
  high-frequency pointer-chasing of an eviction probe.
- **Workload co-residency.** Host orchestration logs that reveal two distinct
  tenants scheduled on NVLink-connected GPUs of the same node, combined with
  unexpected cross-GPU L2 miss-rate spikes, are a behavioral signal an EDR or
  GPU-aware monitor can flag.

## Mitigation

- **Topology-aware isolation.** Do not co-locate mutually distrusting tenants
  on GPUs joined by a coherent NVLink fabric; schedule a tenant onto a whole
  NVLink "island" or a single GPU partition.
- **Disable / restrict peer access.** Turn off GPU peer-to-peer (NVLink P2P)
  reachability between tenant boundaries so one GPU cannot allocate in another's
  L2; partition with MIG / fabric-manager controls.
- **Reduce remote-access fidelity.** Coarse-grained scheduling, link
  partitioning, or rate-limiting cross-GPU traffic raises the attacker's noise
  floor. As a fundamentally microarchitectural channel, mitigation is primarily
  deployment/topology hardening rather than a single patch.

## References

- [Spy in the GPU-box: Covert and Side Channel Attacks on Multi-GPU Systems (arXiv:2203.15981)](https://arxiv.org/abs/2203.15981)
- [Proceedings of the 50th ISCA 2023 (ACM DL)](https://dl.acm.org/doi/10.1145/3579371.3589080)
