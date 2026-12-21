# Prefetch Side Channel (kernel ASLR break)

> Abusing the timing and behavior of the x86 software `prefetch` instructions to learn whether a kernel virtual address is mapped and to resolve virtual-to-physical translations, defeating KASLR and SMAP.

## Mechanism

!!! note
    The x86 `prefetch` instructions (`prefetcht0`, `prefetchnta`, etc.) are
    advisory: software-visible exceptions and permission checks are largely
    suppressed, but the instruction still walks the page tables and its **execution
    time depends on the translation state** of the operand address. Prefetching an
    address that is present in the TLB / paging hierarchy is faster than one that
    must be walked or is unmapped. By timing `prefetch` over candidate kernel
    addresses from user space, an attacker infers which addresses are mapped — and,
    by correlating timings, can reconstruct the paging hierarchy and resolve a
    virtual address to its physical address.

Gruss, Maurice, Fogh, Lipp, Mangard ("Prefetch Side-Channel Attacks: Bypassing
SMAP and Kernel ASLR", CCS 2016) present two attacks: a **translation-level
oracle** that recovers the full paging hierarchy of a process (breaking user and
kernel ASLR) and an **address-translation oracle** that resolves virtual to
physical addresses, bypassing SMAP. Because `prefetch` leaks translation
information regardless of access permissions, it became a foundational KASLR-break
primitive and an ingredient in later attacks (e.g. EntryBleed-style entry-trampoline
leaks).

## Walkthrough

The core measurement: time `prefetch` on a candidate address; cached/mapped
translations resolve faster.

```c
static inline uint64_t time_prefetch(void *addr) {
    uint64_t t0, t1;
    asm volatile("mfence; rdtscp" : "=a"(t0) :: "rcx","rdx","memory");
    __builtin_prefetch(addr, 0, 3);     // prefetcht0; no fault even for kernel addr
    asm volatile("rdtscp" : "=a"(t1) :: "rcx","rdx","memory");
    return t1 - t0;
}
```

Sweeping candidate kernel base addresses reveals the real one as a timing outlier:

```text
for base in KASLR_candidate_bases:
    prime translation state (flush/evict as needed)
    t = min over repeats of time_prefetch(base + known_offset)
    record (base, t)
# The correctly-mapped kernel base shows a systematically different (faster)
# prefetch latency -> KASLR defeated; repeat to resolve V->P for SMAP bypass.
```

## Detection

- Tight loops issuing `prefetch` plus `rdtscp` over kernel-range addresses are an
  unusual pattern; performance-counter monitoring of TLB activity can flag it,
  though the channel itself leaves no architectural fault.

## Mitigation

- **KPTI / KAISER** (kernel page-table isolation) unmaps most of the kernel from
  the user page tables, denying the prefetch oracle its translation targets.
- Stronger KASLR entropy and removing user-accessible high-resolution timers
  raise the cost.

## References

- [Prefetch Side-Channel Attacks: Bypassing SMAP and Kernel ASLR (Gruss et al., CCS 2016, PDF)](https://gruss.cc/files/prefetch.pdf)
- [Prefetch Side-Channel Attacks (ACM CCS 2016)](https://dl.acm.org/doi/10.1145/2976749.2978356)
