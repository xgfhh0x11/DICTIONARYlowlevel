# RIDL (CVE-2018-12127, CVE-2018-12130, CVE-2019-11091)

> Rogue In-Flight Data Load: an MDS-class transient attack that leaks data still in flight inside small CPU buffers (line-fill buffers, load ports) across arbitrary security boundaries.

## Mechanism

RIDL is a member of the Microarchitectural Data Sampling (MDS) family. Where Meltdown and Foreshadow leak from architecturally addressed structures (L1D, cached page-table data), RIDL leaks from the tiny, *unaddressed* staging buffers the core uses to move bytes through the memory pipeline: the **Line Fill Buffers (LFB)**, the **load ports**, and (in sibling work) the store buffer.

!!! note
    The invariant that breaks: when a load faults or is delayed, the core should not forward any data into the dependent transient instructions. Instead, certain Intel cores **speculatively forward whatever stale bytes currently sit in the relevant buffer entry** — bytes that may belong to another thread, process, VM, kernel, or SGX enclave. The buffer is shared across security domains and is *not* tagged by owner, so the security boundary is crossed purely because in-flight data is reused before the fault is recognized and the speculation is squashed.

The named sub-variants map to which buffer is sampled:

- **CVE-2018-12130 — MFBDS** (Microarchitectural Fill Buffer Data Sampling): leaks stale data from the line-fill buffers. This is the core RIDL/ZombieLoad path.
- **CVE-2018-12127 — MLPDS** (Microarchitectural Load Port Data Sampling): leaks data passing through the load ports.
- **CVE-2019-11091 — MDSUM** (MDS on Uncacheable Memory): the same sampling effect manifests even for uncacheable memory accesses.

## Walkthrough

High-level reproduction, per the public mdsattacks.com disclosure:

1. **Trigger a faulting / assisting load.** Issue a load that the core cannot complete immediately (e.g., a page fault, an assist, or an access to a non-present mapping). This opens a transient window before the architectural fault retires.
2. **In-flight data is forwarded.** Inside that window the core forwards stale bytes from the LFB / load-port entry into dependent transient instructions, even though those bytes belong to a different security domain.
3. **Encode into a cache channel.** Use the leaked byte to index a `FLUSH+RELOAD` probe array, so the secret value selects which probe line gets cached.
4. **Decode.** After the window collapses and the fault is handled, time reloads of each probe line; a fast access reveals the leaked byte value.
5. **Repeat and align.** Because sampling is opportunistic (you get whatever happens to be in the buffer), repeat many times and use statistical filtering, victim synchronization, or co-located SMT siblings to reconstruct the target secret.

??? example "Transient encode skeleton (conceptual)"
    ```c
    // probe[256 * 4096] flushed beforehand
    char v = *faulting_ptr;       // transient; forwards stale buffer byte
    (void)probe[v * 4096];        // encode leaked byte into cache
    // (architectural fault is then delivered / suppressed)
    // decode: time probe[i*4096]; the fast line index i is the leaked byte
    ```

Sampling is undirected: RIDL leaks *whatever* is currently transiting the buffer, so attacks pair it with techniques to make the victim's secret flow through the buffer at the right moment (e.g., a co-resident hyperthread repeatedly handling the secret).

## Detection

- Hard to observe from inside the victim. Host-side, look for processes generating sustained high rates of page faults / micro-architectural assists tightly interleaved with `rdtsc`/`rdtscp` timing loops and cache-flush activity (`clflush`).
- EDR/telemetry: unprivileged code that repeatedly induces faults on the same address range, or unusual `FLUSH+RELOAD`-style access patterns over a 256-stride probe buffer, is a weak behavioral indicator.
- Performance-counter monitoring (machine-clears, memory-ordering assists, `MEM_LOAD` events) can flag anomalous transient-execution workloads, but with high false-positive risk.

## Mitigation

- **Microcode + MD_CLEAR / `VERW` buffer overwrite.** Updated microcode repurposes the `VERW` instruction to flush the affected buffers; the OS issues it on every transition to a less-trusted domain (return to userspace, VM entry, idle).
- **Disable SMT / Hyper-Threading** where cross-thread leakage must be eliminated, since sibling threads share the line-fill buffers and load ports.
- **OS/hypervisor scheduling (core/group scheduling)** to avoid co-residency of mutually distrusting tenants on the same physical core.
- Keep firmware and OS patches current; in cloud/SGX settings, follow Intel's TCB-recovery guidance.

## References

- [RIDL and MDS attacks (mdsattacks.com)](https://mdsattacks.com/)
- [Intel: Microarchitectural Data Sampling (INTEL-SA-00233)](https://www.intel.com/content/www/us/en/security-center/advisory/intel-sa-00233.html)
