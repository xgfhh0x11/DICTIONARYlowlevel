# Throwhammer

> Trigger Rowhammer bit flips on a remote server by sending network packets that an RDMA NIC DMAs straight into DRAM — no code execution required.

## Mechanism

!!! note
    Rowhammer flips bits in a DRAM row by activating ("hammering") physically
    adjacent rows faster than the ~64 ms refresh interval, leaking charge across
    rows and security domains. Throwhammer's insight is that **RDMA-capable NICs let
    a remote client write incoming packets directly into a server's DMA buffers,
    bypassing the CPU and its caches** that would otherwise absorb the memory
    traffic. If the remote-controlled buffer accesses hit the same DRAM rows fast
    enough, they hammer victim rows located outside the untrusted buffer. The paper
    observed flips at **560,000 accesses in 64 ms (~9 million accesses/sec)** — a
    rate reachable even by a 10 Gbps NIC — so a remote attacker with no software bug
    and no code on the host can corrupt security-sensitive memory.

## Walkthrough

From Tatar et al., USENIX ATC 2018 (VUSec). Conceptual flow:

1. Find a server exposing RDMA-accessible DMA buffers (their case studies use an
   RDMA-enabled **memcached** and the **HERD** key-value store).
2. Use the RDMA NIC to issue rapid remote reads/writes into those buffers, hammering
   the underlying DRAM rows.
3. Profile for exploitable flips at useful page offsets (the role of the *Throwhammer*
   network profiling tool — the first to scan a host for flips over the network).
4. Apply the classic Rowhammer pattern: induce the victim to place sensitive data
   (e.g. a page-table page) on a corruptible page so a flip yields privilege
   escalation / code execution — "without relying on any software bug."

??? example "Reported numbers (from the paper)"
    - Testbed: two i7-4790 (Haswell) hosts, Mellanox ConnectX-4 NICs, DDR3 (one Hynix,
      one Corsair pair, dual-channel).
    - At 40 Gbps (~52 Mpps): **464 unique flips on Hynix** and **185 on Corsair** in
      **30 minutes**.
    - At 10 Gbps: **first flip after 700.7 s**.
    - Cloud context: EC2 20 Gbps and Azure 56 Gbps VMs were cited as in-range.

## Detection

DMA-driven hammering is hard to observe with CPU performance counters because the
accesses bypass the cores (ANVIL-style detectors rely on counters not raised by DMA).

## Mitigation

The paper ships **ALIS** ("ALlocations ISolated"), an allocator that places CATT-like
**guard rows/zones** around DMA/network buffers in the *DRAM* address space, absorbing
attacker-induced flips. Its key contribution is a physical-to-DRAM address translation
needed because the physical address space is not contiguous in DRAM space. Overhead on
the HERD key-value store: throughput reduced by **0.4%**. Existing defenses (ECC, TRR,
ANVIL, CATT, VUsion) are noted as insufficient against this vector.

## References

- [Throwhammer: Rowhammer Attacks over the Network and Defenses (USENIX ATC 2018)](https://www.usenix.org/conference/atc18/presentation/tatar)
- [Throwhammer paper PDF (VUSec)](https://download.vusec.net/papers/throwhammer_atc18.pdf)
- [Throwhammer project page (VUSec)](https://vusec.net/projects/throwhammer)
