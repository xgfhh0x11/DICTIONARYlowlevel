# CUDA Leaks: Information Leakage in GPU Architectures

> A 2013 study showing that CUDA GPUs (Fermi, Kepler) do not zero shared memory, global memory, or spilled registers between contexts, so a co-resident process can recover a predecessor's data — demonstrated against a GPU AES implementation — using only standard CUDA API calls.

## Mechanism

!!! note "Why it works — the GPU never promises a clean slate between tenants"
    On a CPU, the OS zeroes pages before handing freed memory to a new process, preserving isolation between tenants. GPUs of this era optimized for throughput and **omitted that zeroing**. The broken invariant is *memory confidentiality across CUDA contexts*: when one process finishes, its data persists in GPU memory and is observable by the next process that allocates or schedules onto the same regions.

    Di Pietro, Lombardi and Villani document three leakage primitives:

    - **Shared memory leakage.** On-chip `__shared__` memory is not cleared between kernel launches. A second process launching a kernel can read whatever a prior kernel left in shared memory.
    - **Global (device) memory leakage.** `cudaMalloc`'d device memory is handed out without zeroing. If process B allocates the same amount that A freed, B reads back A's contents. Notably this affects even `cudaHostAlloc` pinned memory.
    - **Register-spill leakage.** When a kernel demands more registers than exist, the compiler **spills** them to global memory. By forcing massive register pressure, an attacker reads spilled regions — and uniquely, can do so *while the victim still owns the memory* (before `cudaFree`).

    Because all three use only the public CUDA Runtime API, no root, no driver bug, and no physical access are required — just co-residency on the same GPU (the same-system or shared-cloud threat model). The trade-off the authors call out is explicit: vendors omitted per-launch zeroing to avoid its runtime overhead.

## Walkthrough

The following fragments are illustrative and follow the disclosed paper; they read uninitialized memory, they are not a novel exploit.

**Global-memory recovery (victim then attacker):**

1. Victim allocates, fills, and later frees device buffers, then exits.
2. Attacker allocates buffers of the same size and copies them back to host without initializing them:

```c
// Attacker: read back whatever the previous tenant left behind
size_t n = victim_size;            // match the freed allocation size
char *d_buf; cudaMalloc(&d_buf, n);            // no zeroing performed by CUDA
char *h_buf = (char *)malloc(n);
cudaMemcpy(h_buf, d_buf, n, cudaMemcpyDeviceToHost);
// h_buf now contains residual data from the prior process
```

The paper's recovery loop allocates *all* available GPU memory and scans it for known plaintext markers (the authors used the opening of Dante's *Divine Comedy*) or key material.

**Register-spill leakage (force a spill, then read it):**

```c
// Declare far more registers than the hardware provides -> compiler spills to global memory
asm(".reg .u32 r<8300>;");
asm("mov.u32 %0, r0;" : "=r"(regs32[0]));   // read a spilled slot back out
// repeat across thousands of registers to sweep spilled global memory
```

??? example "AES case study — reported recovery rates"
    Against SSLShader's GPU-accelerated AES, the authors recovered keys or plaintext in roughly **30% of trials on Kepler** (GeForce GT 640) and **12% on Fermi** (Tesla C2050). SSLShader's use of `cudaHostAlloc` did not prevent leakage.

## Detection

- **Workload audit.** On shared/multi-tenant GPUs, treat any process that allocates large buffers and immediately reads them without writing first as suspicious — that is the signature of a residual-memory sweep.
- **Telemetry.** Monitor for kernels with anomalous register pressure (forcing spills) or repeated allocate-read-free cycles consuming all free VRAM.
- **Provenance.** In CI/cloud, log which tenants share a physical GPU; leakage requires co-residency, so scheduling records bound the exposure window.

## Mitigation

!!! warning "Zero GPU memory at the trust boundary — do not rely on the GPU to do it"
    - **Application level:** explicitly `cudaMemset(ptr, 0, size)` device buffers *before freeing* sensitive data, and clear `__shared__` memory at kernel exit (the paper measured this in-kernel zeroing at roughly 1.66 ms on Kepler / 0.27 ms on Tesla — small for typical buffers).
    - **Platform level:** prefer GPUs/drivers that scrub memory between contexts; modern data-center GPUs and current drivers provide context/MIG isolation and memory clearing that the studied parts lacked. Do not place mutually distrusting tenants on a single legacy GPU.
    - **Register spills:** mitigation requires driver cooperation (a closed NVIDIA component) to avoid spilling into regions still owned by others and to zero spilled slots on release — another reason to keep drivers/firmware current.

## References

- [arXiv:1305.7383 — CUDA Leaks: Information Leakage in GPU Architectures (Di Pietro, Lombardi, Villani)](https://arxiv.org/abs/1305.7383)
- [ar5iv full text — CUDA Leaks: Information Leakage in GPU Architectures](https://ar5iv.labs.arxiv.org/html/1305.7383)
