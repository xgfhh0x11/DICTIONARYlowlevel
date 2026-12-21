# LeftoverLocals: Listening to LLM responses through leaked GPU local memory (CVE-2023-4969)

> Trail of Bits' GPU memory-disclosure vulnerability (CVE-2023-4969): GPU **local memory** is not cleared between kernel invocations or between processes, so a "listener" kernel can read another process's leftover compute results — including the intermediate values of an LLM's inference — across process and container boundaries.

## Mechanism

!!! note
    GPU programming frameworks (OpenCL, Vulkan, Metal, CUDA) expose a fast,
    on-chip scratchpad called **local memory** (OpenCL `__local`, CUDA shared
    memory, Metal threadgroup memory). It is shared among the threads of a
    workgroup and is *much* faster than global memory, so kernels stage
    intermediate data there.

    The invariant that should hold for isolation is that **memory handed to one
    process must not contain another process's data**. On CPUs the OS zeroes
    pages before reuse. On the affected GPUs, **local memory is not zeroed**
    between one kernel's execution and the next, and not between processes. When
    a kernel finishes, its leftover values sit in the physical local-memory
    banks; when the next kernel (possibly from a different process) is scheduled
    onto the same compute unit and reads *uninitialized* local memory, it
    observes the previous tenant's residue.

    Because GPUs are heavily multiplexed and lack the per-process memory
    scrubbing CPUs have, a malicious process can repeatedly allocate large local
    buffers, read them uninitialized, and harvest fragments of whatever ran
    before it — a covert/side read across the GPU's tenant boundary.

## Walkthrough

The following is the conceptual listener/writer technique published by the
researchers; it does not require any privilege beyond running GPU compute.

**Writer (victim model).** A normal GPU workload — for example an LLM doing
inference via `llama.cpp` — stages activations and matrix-multiply results in
local memory. When each kernel completes, those values remain in the local
memory banks.

**Listener (attacker).** A second, co-resident process repeatedly dispatches a
trivial kernel that declares a large local array and **reads it without first
writing it**, copying the uninitialized contents back to global memory where the
host can inspect them:

??? example "Conceptual listener kernel (OpenCL-style, reads uninitialized local memory)"
    ```c
    __kernel void listener(__global float *out) {
        __local float canary[LOCAL_SIZE];   /* not initialized */
        size_t lid = get_local_id(0);
        /* read leftover local memory and exfiltrate it to global memory */
        out[get_global_id(0)] = canary[lid];
    }
    ```
    Iterated across many dispatches, `out` fills with residue from whichever
    kernel last used those local-memory banks. The researchers showed the
    listener can reconstruct an LLM's output because the model's intermediate
    tensors leak through this residue — letting the attacker "listen" to another
    user's LLM responses.

**Affected vendors.** The disclosure (CVE-2023-4969) lists GPUs from **Apple,
AMD, Qualcomm, and Imagination Technologies** as impacted; the leak crosses
process and container boundaries on vulnerable stacks.

!!! warning
    The technique only reads memory the GPU failed to scrub — it is a disclosure
    primitive, not memory corruption. Reliability depends on co-residency and
    scheduling; it is a real cross-tenant confidentiality break on affected
    hardware, especially significant for ML/LLM workloads sharing a GPU.

## Detection

- This is a passive read with no corruption, so it is hard to detect at runtime.
  Practical signals: an unprivileged process repeatedly dispatching kernels that
  read large uninitialized local buffers in a tight loop.
- Verify driver/firmware patch levels on the affected vendors' stacks.

## Mitigation

- Apply vendor fixes: Qualcomm shipped firmware/kernel patches; Apple, AMD, and
  Imagination addressed it in driver/firmware updates per the coordinated
  disclosure. Confirm the patched driver is installed.
- **Zero local memory** before kernel dispatch (a compiler/runtime pass that
  initializes local memory, or an explicit clearing kernel between tenants).
- Avoid sharing a GPU between mutually distrusting tenants for sensitive
  workloads; isolate ML inference per-tenant. AMD's optional secure-compute
  feature for this is disabled by default.

## References

- [LeftoverLocals: Listening to LLM responses through leaked GPU local memory — Trail of Bits](https://leftoverlocals.com)
- [LeftoverLocals (academic paper), arXiv:2401.16603](https://arxiv.org/abs/2401.16603)
