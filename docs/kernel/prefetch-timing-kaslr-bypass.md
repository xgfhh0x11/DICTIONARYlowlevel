# Prefetch timing KASLR bypass

> Time the `prefetch` instruction on kernel addresses from unprivileged user code: prefetch performs address translation without a privilege check, so its latency leaks whether a kernel address is mapped — recovering the KASLR offset and the direct-physical map (Gruss et al., CCS 2016).

## Mechanism

!!! note
    The x86 software-prefetch instructions (`prefetcht0/t1/t2/nta`) are *hints*: they walk the
    page tables and warm the cache for an address, but unlike a normal load they **do not
    fault and do not enforce privilege**. An unprivileged process can therefore execute
    `prefetch` on a kernel virtual address and observe how long it takes. The latency depends
    on the state of the translation: a kernel address that is actually mapped (its translation
    is cacheable / lands in the TLB) prefetches measurably faster than an unmapped one, whose
    page-table walk terminates early or differently. Because KASLR only adds a randomized
    offset to an otherwise fixed kernel layout, sweeping candidate base addresses and picking
    the one with the "mapped" timing signature directly reveals the randomization secret. The
    same oracle, applied to the kernel's **direct-physical map (physmap)** — which maps all
    RAM at a fixed virtual region — resolves virtual addresses to physical ones, which is what
    makes ret2dir-style SMAP bypasses possible.

## Walkthrough

The core measurement: serialize, read the cycle counter, prefetch the target, read the
counter again, and keep the minimum over many trials to filter noise.

```c
static inline uint64_t time_prefetch(void *addr) {
    uint64_t t0, t1;
    asm volatile("mfence; lfence; rdtscp" : "=a"(t0) :: "rcx","rdx");
    asm volatile("lfence");
    __builtin_prefetch(addr, 0, 0);          /* prefetchnta */
    asm volatile("rdtscp" : "=a"(t1) :: "rcx","rdx");
    asm volatile("lfence");
    return t1 - t0;
}
```

To locate the kernel base, probe each KASLR-aligned candidate and take the minimum latency:

```c
for (uint64_t base = KERNEL_LO; base < KERNEL_HI; base += KASLR_ALIGN) {
    uint64_t best = ~0ULL;
    for (int i = 0; i < ROUNDS; i++) {
        uint64_t t = time_prefetch((void *)base);
        if (t < best) best = t;
    }
    record(base, best);                      /* mapped base shows a distinct low band */
}
```

??? example "What the timing distribution shows"
    Two attacks build on this oracle:

    - **Translation-level oracle** — distinguishes, per candidate address, whether a mapping
      exists, recovering the paging hierarchy and thus user-space and kernel-space ASLR.
    - **Address-translation (physmap) recovery** — resolves a virtual address to its physical
      frame by finding which physmap address prefetches identically, defeating SMAP on 64-bit
      Linux for ret2dir.

    The signal is the *minimum* over trials: a single sample is dominated by TLB/cache state
    and interrupts, but the floor of the distribution is stable enough to separate "mapped"
    from "unmapped" candidates. The paper also demonstrated breaking Windows 10 kernel ASLR
    with the same primitive, and the attacks ran inside Amazon EC2 VMs.

!!! warning
    Results are microarchitecture- and microcode-dependent. `rdtsc` granularity, prefetch
    behavior, and later mitigations (notably **KPTI/KAISER**, the strong kernel isolation the
    same authors proposed) change or remove the signal. KPTI unmaps most of the kernel from
    the user page tables, collapsing the timing difference the attack relies on — so on KPTI
    systems this specific oracle is largely neutralized and other leaks
    (see [entrybleed-kpti-kaslr-bypass](entrybleed-kpti-kaslr-bypass.md)) are needed instead.

## Mitigation

- **KPTI / page-table isolation** (KAISER) — the canonical fix; unmapping the kernel from the
  user address space removes the prefetch timing difference for most of the kernel.
- Reducing timer resolution available to unprivileged code raises the measurement bar but is
  not a complete defense.

## References

- [Prefetch Side-Channel Attacks: Bypassing SMAP and Kernel ASLR (Gruss, Maurice, Fogh, Lipp, Mangard — CCS 2016)](https://gruss.cc/files/prefetch.pdf)
- [Publication record — Graz University of Technology](https://tugraz.elsevierpure.com/en/publications/prefetch-side-channel-attacks-bypassing-smap-and-kernel-aslr/)
