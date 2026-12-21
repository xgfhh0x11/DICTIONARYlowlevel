# Prefetch Side-Channel KASLR Break

> The `prefetch` instructions execute in data-dependent time: their latency leaks whether a virtual address is mapped and which translation-cache level holds its mapping — an unprivileged oracle that locates the kernel direct map and text, defeating KASLR.

## Mechanism

!!! note "Why it works"
    `prefetch*` is a *hint*: software-prefetch instructions (`prefetchnta`,
    `prefetcht0`/`t1`/`t2`, `prefetchw`) never fault and never check
    privilege — the CPU is free to ignore them. But it does not ignore them
    *for free*. To act on the hint the core must translate the supplied virtual
    address, and that translation walks (or hits) the **TLB and the paging-
    structure caches**. The amount of work — and therefore the instruction's
    execution time — depends on **how much of the translation is already cached**
    and on **whether the address is mapped at all**.

    Gruss et al. ("Prefetch Side-Channel Attacks", CCS 2016) turn this into two
    oracles. The *translation-level oracle* recovers, from timing alone, at which
    level (PML4/PDPT/PD/PT) a virtual address stops being mapped — reconstructing
    a process's paging hierarchy and thus its ASLR/KASLR layout. The *address-
    translation oracle* exploits that the kernel **direct-physical map** aliases
    all of physical memory: prefetching the (cacheable) direct-map alias of a
    user page primes the cache for that physical line, which is then observable
    via the user mapping — resolving virtual→physical addresses and locating the
    direct map. Because the timing difference comes from the **architecturally
    inaccessible** mapping state, neither SMAP, SMEP, nor KASLR's randomized base
    hides it: a base that is mapped is consistently faster to "touch" than an
    unmapped guess.

## Walkthrough

The core is a `prefetch` followed by an `rdtsc`-bracketed timing of a *second*
access, serialized so the measurement is not reordered around the prefetch.

**1. Serialized timing of a probe address.** Conceptually, for each candidate
kernel base address you measure how the prefetch affects subsequent access time:

```c
// inaccessible kernel virtual address candidate
static inline uint64_t probe(void *addr) {
    uint64_t t0, t1;
    asm volatile("mfence");
    t0 = __rdtscp(&aux);
    __builtin_prefetch(addr, 0, 0);   // prefetchnta — never faults
    t1 = __rdtscp(&aux);
    asm volatile("mfence");
    return t1 - t0;                    // cycles the prefetch itself took
}
```

`rdtscp` is partially serializing; pair it with `mfence`/`lfence` so the
prefetch's translation work lands inside the measured window. Average many
samples per address and take the minimum to suppress noise.

**2. Sweep the KASLR base candidates.** The kernel image base is randomized over
a small set of 2 MB-aligned slots:

```c
for (uint64_t base = KERNEL_LOW; base < KERNEL_HIGH; base += STEP) {
    uint64_t min = ~0ULL;
    for (int i = 0; i < TRIES; i++) {
        uint64_t c = probe((void*)base);
        if (c < min) min = c;
    }
    record(base, min);   // mapped base => systematically lower minimum
}
```

The mapped (real) base prefetches faster than unmapped guesses because the
translation is present in the paging-structure caches/TLB; the outlier base is
the leaked KASLR offset.

**3. ret2dir / direct-map resolution (address-translation oracle).** Prefetching
the direct-map alias of a known user physical page and timing the user mapping
afterward resolves the virtual→physical relationship, exposing where the
direct-physical map lives — the building block the paper uses to bypass SMAP and
enable [ret2dir](../kernel/ret2dir.md).

!!! warning "It is a timing oracle, not a leak primitive"
    Prefetch does **not** read privileged data into a register. It only changes
    *microarchitectural state* (cache/TLB occupancy) that you then time. The
    signal is small (tens of cycles) and CPU-/microcode-dependent; on many
    later parts the differential is reduced or absent.

## Detection

Hard to detect from software: the attack is a tight unprivileged loop of
`prefetch`/`rdtsc` with no syscalls and no faults. Performance-counter monitoring
for anomalous `rdtsc`/`rdtscp` rates or TLB-miss patterns is the usual angle, but
it is noisy. Disabling unprivileged `rdtsc` (`CR4.TSD`) removes the cheapest
timer but coarser timing sources remain.

## Mitigation

(*Residual risk / bypass.*) [KPTI / KVA shadow](kpti.md) removes most kernel
mappings from the user page tables, so user-mode prefetch of kernel addresses
finds nothing to translate — closing the classic variant. The
[EntryBleed](../kernel/entrybleed-kpti-kaslr-bypass.md) attack revives it against
KPTI by prefetching the few addresses that *must* stay mapped in the user page
tables (the syscall entry trampoline), re-deriving the kernel text base.
Stronger entropy ([KASLR](kernel-address-space-layout-randomization.md),
[FG-KASLR](function-granular-kaslr.md)) raises the sweep cost but does not remove
the oracle. See also [prefetch-timing-kaslr-bypass](../kernel/prefetch-timing-kaslr-bypass.md)
and the standalone [prefetch-side-channel](../sidechannel/prefetch-side-channel-attack.md).

## References

- D. Gruss, C. Maurice, A. Fogh, M. Lipp, S. Mangard. *Prefetch Side-Channel
  Attacks: Bypassing SMAP and Kernel ASLR.* ACM CCS 2016. —
  <https://dl.acm.org/doi/10.1145/2976749.2978356>
- Graz University of Technology publication record (open-access copy). —
  <https://graz.elsevierpure.com/en/publications/prefetch-side-channel-attacks-bypassing-smap-and-kernel-aslr>
