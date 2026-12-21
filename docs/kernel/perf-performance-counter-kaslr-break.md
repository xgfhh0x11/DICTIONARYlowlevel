# perf performance-counter KASLR break

> Unprivileged access to CPU performance counters (via `perf_event_open` / `rdpmc`) leaks the KASLR kernel base: a counter influenced by page-table walks distinguishes the mapped kernel image from non-present addresses, and older kernels even leaked raw kernel IPs through `PERF_SAMPLE_IP`.

## Mechanism

!!! note
    The x86-64 kernel image is mapped on a 2 MB boundary inside a 1 GB window
    (`0xffffffff80000000`–`0xffffffffc0000000`), giving **9 bits of entropy → 512
    candidate slots**. KASLR's secret is just *which* of those 512 slots holds the
    kernel. Two distinct performance-monitoring oracles reveal it:

    1. **Page-walk counting (PMC oracle).** Non-present pages are never cached in the
       TLB, so a load to an unmapped address *always* triggers a page-table walk,
       whereas a load to a present, recently-accessed kernel page hits the TLB and
       walks nothing. A counter such as `DTLB_LOAD_MISSES.WALK_COMPLETED_2M_4M`
       (or any counter correlating to page-walk count/cycles) therefore reads
       differently at the true kernel base than at the 511 unmapped slots. The fault
       from touching the kernel address is suppressed via speculative/transient
       execution, a TSX transaction, or a fault handler.
    2. **IP sampling.** On kernels before the `perf_event_paranoid` default was
       tightened, `perf_event_open` with `PERF_SAMPLE_IP` records the *instruction
       pointer* at which a sampled event fired. Sampling a syscall-heavy child and
       taking the minimum high-bits prefix of kernel IPs directly reveals the
       randomized kernel base — no timing needed.

!!! warning
    Counter names and offsets are microarchitecture- and kernel-specific. The
    page-walk counter is an *event*, not a fixed value — derive it per target.
    `perf_event_paranoid` gating (below) decides whether either oracle is reachable
    unprivileged.

## Walkthrough

**PMC page-walk timing (CounterLeak, Weber et al. "Reviving Meltdown 3a"):**

```text
for slot in 0 .. 511:                 # 512 possible 2 MB-aligned kernel slots
    addr = 0xffffffff80000000 + slot * 0x200000
    arm/program DTLB_LOAD_MISSES.WALK_COMPLETED_2M_4M   # page-walk counter
    transient/TSX/fault-suppressed load from addr       # touch candidate
    delta = leak_counter_via_rdpmc()                    # CounterLeak read
# The first slot whose page-walk count/cycles change abnormally is the kernel
# (its .rodata first page, __start_rodata, is frequently accessed -> TLB-resident).
```

Reported result: Intel Celeron J4005, Ubuntu 20.04, Linux 5.4.0 — **98% success
(n=100), median 4.7 s**. (Also demonstrated on Celeron N3350 / Ubuntu 22.04 / 5.15.0.)

**Stall-counter variant (EchoLoad, "KASLR: Break It, Fix It, Repeat", Canella/Gruss
et al.):** rather than page walks, count CPU stalls. On Intel,
`CYCLE_ACTIVITY.STALLS_MEM_ANY` / `L1D_PEND_MISS.PENDING_CYCLES` show that
non-present pages stall (no memory-hierarchy access) while present kernel pages do not;
running this over all 512 offsets de-randomizes the kernel even on Meltdown-immune
Cascade Lake.

**Legacy IP sampling (Lizzie Dixon, "Breaking KASLR with perf", 2017):**

```c
struct perf_event_attr pe = {
    .type = PERF_TYPE_SOFTWARE,
    .config = PERF_COUNT_SW_TASK_CLOCK,
    .sample_type = PERF_SAMPLE_IP,   /* record instruction pointer of samples */
    /* ... */
};
/* Fork a child looping on uname(); sample its IP; collect ~100 kernel-range
 * samples from the syscall handler; the minimum high-bits prefix = kernel base. */
uint64_t prefix = sample->ip & ~0xffffffULL;
if (prefix < min) min = prefix;       /* min prefix reveals KASLR slide */
```

This worked while `/proc/sys/kernel/perf_event_paranoid` defaulted to `1` (pre-4.6),
which permitted unprivileged kernel-IP sampling.

## Detection

A process opening `perf_event_open` and then sweeping the `0xffffffff8...` range, or
tight `rdpmc` loops correlated with faulting loads at kernel addresses, is an unusual
pattern — but all instructions used are unprivileged and leave no kernel-side artifact.

## Mitigation

- Raise `kernel.perf_event_paranoid` to `2` (default on modern Debian/Ubuntu) or `3`
  to deny unprivileged `perf_event_open`; this closes the IP-sampling oracle and
  unprivileged counter programming.
- The page-walk/stall oracles survive if a counter is already programmed and readable
  via `rdpmc` (`CR4.PCE`), so restrict `rdpmc` to ring 0.
- `FLARE` (Canella et al.) maps dummy pages so every kernel-range address is *present*,
  removing the present/non-present distinction the oracles depend on.

## References

- [Breaking KASLR with perf (Lizzie Dixon, 2017)](https://blog.lizzie.io/kaslr-and-perf.html)
- [KASLR: Break It, Fix It, Repeat (Canella, Schwarz, Haubenwallner, Schwarzl, Gruss — ASIA CCS 2020)](https://gruss.cc/files/kaslrbfr.pdf)
- [Reviving Meltdown 3a / CounterLeak (Weber et al., arXiv:2310.04192)](https://arxiv.org/pdf/2310.04192)
