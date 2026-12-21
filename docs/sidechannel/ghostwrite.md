# GhostWrite (CVE-2024-44067)
> A faulty vector instruction on T-Head XuanTie C910/C920 RISC-V cores operates directly on physical addresses, bypassing the MMU and caches and granting unprivileged attackers arbitrary physical-memory read/write.

## Mechanism

!!! note "Bug class: an architectural CPU defect, not a speculation side channel"
    Unlike Spectre/Meltdown-style transient leaks, GhostWrite is a **deterministic, architectural** bug in silicon: certain vector-extension instructions on the T-Head XuanTie C910 (and related C920) are mis-implemented so that they **treat their operand as a physical address** rather than a virtual one.

    The broken security invariant is the most fundamental one a CPU provides: **virtual-memory isolation**. Normally every user-mode memory access goes through the MMU, which translates virtual to physical and enforces page permissions. The faulty vector store/load skips this entirely:

    - It accesses **physical memory directly**, bypassing page tables and process isolation.
    - It **bypasses the cache hierarchy**, so the access is not reflected in normal cache coherence/state.
    - It is **invisible in performance counters**, leaving essentially no microarchitectural trace.

    The result is that **any unprivileged process** can read and write arbitrary physical memory — kernel memory, other processes, and memory-mapped device registers — yielding full device takeover (root, hypervisor escape from a VM, hijacking peripherals). Because it is an instruction-level architectural defect, no amount of OS-level isolation or speculation barriers can contain it.

## Walkthrough

??? example "High-level conceptual flow (GhostWrite / RISCVuzz, CISPA)"
    Conceptual only — no instruction encoding or addresses:

    1. **Differential CPU fuzzing.** The researchers built **RISCover**, a differential fuzzer that generates short randomized programs (including illegally-encoded and undocumented instructions), runs the *same* program on several different RISC-V CPUs, and compares architectural results.

    2. **Spot the divergence.** On the T-Head C910, certain vector-store instructions that other RISC-V cores reject (illegal-instruction trap) instead executed and produced anomalous memory effects — the tell-tale sign of an architectural bug.

    3. **Characterize the primitive.** The anomalous vector instruction was shown to write to a chosen **physical** address regardless of the current page tables, giving a direct arbitrary-physical-write primitive (and a corresponding read).

    ```text
    user mode:  vector_store(<value>, <physical-address-operand>)
    expected:   translate via MMU + permission check
    actual:     write lands at the raw physical address, no MMU, no cache
    ```

    4. **Impact.** From unprivileged code this is enough to overwrite kernel structures or device registers and escalate to full control. Confirmed on boards/instances using the C910 (e.g., TH1520-based Lichee Pi 4A, Milk-V Meles, BeagleV-Ahead) and C920 (SG2042-based systems), including bare-metal cloud instances.

## Detection

- **Hard to detect at runtime:** by design the faulty access bypasses caches and is invisible to performance counters, so HPC/EDR telemetry will not flag it. The CISPA team notes no specific detection tooling exists.
- **Static/inventory approach:** identify affected hardware (XuanTie C910/C920 cores: TH1520, SG2042 SoCs) via CPU/SoC identification and treat all such devices as exposed.
- **Crash/corruption forensics:** unexplained kernel memory corruption or device-register tampering on affected RISC-V boards may be the only observable downstream symptom.

## Mitigation

- **Disable the vector extension** — the only effective fix. This removes the faulty instructions but disables a large fraction of CPU functionality (significant performance loss).
- **Kernel default:** Linux 6.14+ automatically disables the vector extension on affected T-Head cores (e.g., via `CONFIG_RISCV_ISA_V` handling for the buggy hardware).
- **No microcode patch:** because it is a hardwired architectural defect, it cannot be fixed by microcode or software workaround short of disabling the vector unit.
- **Procurement/isolation:** avoid running untrusted workloads (multi-tenant cloud/containers) on affected silicon until vector is disabled.

## References

- [GhostWrite attack site](https://ghostwriteattack.com/)
- [GhostWrite — CISPA Helmholtz Center](https://cispa.de/en/ghostwrite)
- [CVE-2024-44067 — NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-44067)
- [RISCover / RISCVuzz paper PDF (CCS 2025)](https://ghostwriteattack.com/riscover_ccs25.pdf)
