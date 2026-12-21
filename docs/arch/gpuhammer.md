# GPUHammer

> First peer-reviewed Rowhammer bit flips on a discrete GPU: reverse-engineer NVIDIA's undocumented GDDR6 address mapping via timing, then hammer to flip bits in GPU DRAM — a single flip in ML weights drops model accuracy from ~80% to 0.1%.

## Mechanism

!!! note "Rowhammer follows the silicon onto the GPU"
    Rowhammer is a property of dense DRAM, and GPU memory (GDDR6) is dense DRAM
    too. The obstacles are GPU-specific: NVIDIA does **not** expose the
    physical-to-DRAM (bank/row) mapping even to privileged software, and the GPU
    memory system has high internal parallelism and its own access path. GPUHammer
    overcomes the first obstacle by **reverse-engineering the proprietary mapping
    using timing side channels** (row-buffer hit/miss latency), recovering which
    GPU virtual/physical addresses land on adjacent rows of the same bank.

    With the mapping known, the attacker issues access patterns that repeatedly
    activate aggressor rows fast enough to disturb a victim row in GDDR6, flipping
    bits — the same charge-leakage effect as on CPU DRAM, now inside the GPU.

It is the GPU-memory analogue of [Rowhammer](rowhammer.md), and it depends on
[DRAM bank/row addressing reverse-engineering](dram-bank-row-addressing-reverse-engineering.md)
done through [row-buffer conflict timing](row-buffer-conflict-timing.md).

## Walkthrough

**1. Reverse-engineer the GDDR6 mapping.** Use GPU-side timing of row-buffer
conflicts to recover the bank/row addressing functions.

```text
[*] timing row-buffer hits vs misses on RTX A6000 (GA102, 48GB GDDR6)
[*] recovered bank/row mapping functions
```

**2. Build same-bank aggressor sets and hammer.** Allocate GPU memory, derive
row-adjacent aggressors, and hammer in a tight access loop.

```text
[*] hammering aggressor rows...
[+] observed 1,171 bit flips across tested banks
```

**3. Weaponise the flip.** Target a victim allocation (e.g. an ML model's
weights) so a single flip corrupts a high-impact value.

??? example "Impact on ML inference"
    ```text
    target:  NVIDIA RTX A6000, GDDR6, ECC OFF (default on this class)
    effect:  a single bit flip in model weights
    result:  accuracy ~80% -> ~0.1%
    ```

!!! warning "ECC and memory type matter"
    GPUHammer demonstrated flips on **RTX A6000 (GDDR6)**. On the tested **A100
    (HBM2e)** no flips were observed, and datacenter parts using HBM3/HBM3e
    (H100/H200/B200) ship with ECC enabled by default — so impact varies sharply
    by SKU and memory technology. NVIDIA's guidance is to enable ECC where
    available.

## Detection

- GPU ECC error counters (where present) spiking under workload.
- Anomalous GPU memory access patterns saturating specific banks.

## Mitigation

- **Enable GPU ECC** where the card supports it (corrects single-bit flips).
- **Refresh/TRR-equivalent in-DRAM mitigations** in newer GDDR/HBM.
- Avoid co-tenanting untrusted GPU workloads on ECC-off consumer/pro cards.

## References

- Lin, Qu, Saileshwar. *GPUHammer: Rowhammer Attacks on GPU Memories are Practical.* USENIX Security 2025 — <https://www.usenix.org/system/files/usenixsecurity25-lin-shaopeng.pdf>
- *GPUHammer* project page — <https://gpuhammer.com/>
