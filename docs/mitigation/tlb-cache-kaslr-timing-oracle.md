# TLB/Cache KASLR Timing Oracle

> Use access-timing differences between mapped and unmapped kernel pages to recover the randomized kernel base, defeating KASLR from an unprivileged process.

## Mechanism

Kernel ASLR (KASLR) hides the kernel's base by randomizing where kernel code and
data land in the shared upper half of the virtual address space. The secret is
*where* in that range the kernel is mapped. Crucially, the page tables, TLB, and
caches that back those addresses are **shared microarchitectural resources**: a
user process and the kernel contend for the same TLB entries and cache lines, and
the MMU treats a mapped page differently from an unmapped one even when the
unprivileged process is not allowed to read the data.

!!! note "Why it works"
    A memory access (or address-translation attempt) to a *mapped* kernel page
    resolves through an existing page-table entry and may hit a warm TLB entry or
    cache line; an access to an *unmapped* page must walk the page tables and
    ultimately fault. These two outcomes have **different, measurable latencies**.
    By sweeping candidate kernel base addresses at page granularity and timing each
    probe, an attacker builds a map of which pages are mapped — and the boundary of
    the mapped region reveals the randomized kernel base. Permission checks stop
    you from *reading* kernel data, but they do not erase the timing footprint of
    translation/fault handling.

## Walkthrough

Hund, Willems, and Holz (IEEE S&P 2013) demonstrate three concrete oracles that all
exploit this timing gap from an unprivileged user process:

- **Double page fault** — Access a kernel address that faults, catch the fault, then
  access it again. The timing of fault delivery/handling differs depending on
  whether an underlying paging structure for that address is present, leaking
  mapping information at the granularity of a paging structure.
- **Cache probing** — Prime the cache, attempt a kernel access (which faults), then
  measure eviction/access timing of attacker-controlled lines. Address translation
  for a mapped kernel page perturbs cache state differently from an unmapped one.
- **TLB timing** — Touching a mapped kernel page can install or refresh a TLB entry;
  a subsequent operation that depends on TLB state runs measurably faster than for
  an unmapped page, exposing which pages are resident.

The general probing loop (pseudocode, not a runnable exploit):

```c
// For each candidate kernel base page, measure access/fault latency.
for (uintptr_t cand = KERNEL_LOW; cand < KERNEL_HIGH; cand += PAGE_SIZE) {
    flush_relevant_state();               // TLB/cache hygiene before the probe
    uint64_t t0 = rdtscp_serialized();
    probe_faulting_access(cand);          // faults; handler returns control
    uint64_t t1 = rdtscp_serialized();
    record(cand, t1 - t0);                // mapped vs unmapped -> distinct timing
}
// The transition in the timing histogram marks the start of mapped kernel pages.
```

??? example "Interpreting the timing histogram"
    Across the candidate range you expect a bimodal distribution: a cluster of
    "fast" samples corresponding to mapped/translatable pages and a cluster of
    "slow" samples for unmapped pages (or vice versa, depending on the oracle).
    The edge between the two clusters — repeated over many trials to suppress
    noise — pinpoints the kernel base modulo the randomization granularity.

!!! warning "Calibration and noise"
    Exact thresholds, cycle counts, and which oracle works best are
    microarchitecture-specific. The numbers in the original paper apply to the
    specific CPUs the authors tested; do not assume them on other hardware. SMT,
    prefetchers, frequency scaling, and interrupts all add noise, so real attacks
    average many samples per candidate.

## Detection

- Generic side-channel telemetry is weak, but the access pattern is unusual:
  tight loops of faulting accesses to kernel addresses plus high-resolution
  timing (`rdtsc`/`rdtscp`). Excessive minor/segfault rates from a single process
  can be a heuristic signal.
- This is a building block; downstream privilege escalation (the actual exploit)
  is usually where EDR/auditing catches the chain.

## Mitigation

The structural fix is to **unmap the kernel from user page tables** so user-mode
probes have no mapped kernel pages to time. This is exactly what
[KPTI](kpti.md) (Kernel Page-Table Isolation) does: in user mode the kernel's
mappings are absent, collapsing the mapped/unmapped timing distinction for kernel
addresses. KPTI was deployed primarily for Meltdown but also blunts this class of
KASLR timing oracle.

Residual risk and related work:

- KPTI leaves a small trampoline/entry region mapped; later attacks
  (the [prefetch side-channel KASLR break](prefetch-side-channel-kaslr-break.md) and
  EntryBleed-style probes) target residual mapped structures or use the `prefetch`
  instruction's translation-dependent timing. See also
  [prefetch-timing-kaslr-bypass](../kernel/prefetch-timing-kaslr-bypass.md).
- Finer-grained / re-randomizing KASLR (e.g. function-granular layouts) raises the
  attacker's work but does not by itself remove the timing channel.
- General hardening: reduce timer resolution available to untrusted code and
  disable SMT where the cross-thread variant matters.

## References

- Ralf Hund, Carsten Willems, Thorsten Holz, "Practical Timing Side Channel Attacks Against Kernel Space ASLR", IEEE S&P 2013 — https://www.ieee-security.org/TC/SP2013/papers/4977a191.pdf
- NDSS programme page (authors/date) — https://www.ndss-symposium.org/ndss2013/ndss-2013-programme/practical-timing-side-channel-attacks-against-kernel-space-aslr/
- Gruss et al., "Prefetch Side-Channel Attacks: Bypassing SMAP and Kernel ASLR", CCS 2016 — https://gruss.cc/files/prefetch.pdf
