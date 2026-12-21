# TagBleed tagged-TLB KASLR break

> Kernel page-table isolation (KPTI/KAISER) was meant to kill TLB-based KASLR breaks, but tagged TLBs (PCID/ASID) leave kernel translations resident across the user/kernel switch; TagBleed probes those residual TLB entries to recover kernel virtual-address bits.

## Mechanism

!!! note
    To make page-table isolation affordable, x86 tags TLB entries with a
    **Process-Context Identifier (PCID)** (ARM uses an **ASID**). Tagging lets
    the CPU keep entries from multiple address spaces in the TLB and skip the
    full flush on a context switch — entries are simply filtered by tag. That
    optimization is exactly what TagBleed abuses: after a kernel syscall returns
    to user space, the **kernel's TLB entries remain resident** instead of being
    flushed. The TLB is **set-associative**, and which **set** an entry occupies
    is a function of the page's **virtual-address bits**. KASLR randomizes those
    bits, so *which sets the kernel populated* is itself secret. By evicting
    chosen TLB sets and timing whether a subsequent kernel access incurs a TLB
    miss, the attacker learns which sets the kernel touched — and therefore the
    randomized kernel virtual-address bits that index them. Isolation hid the
    kernel's *data*, but the tagged TLB still leaks its *addressing*.

## Walkthrough

Evaluated on an Intel Core i7-6700K (Skylake) with PCID-tagged TLBs; the attack
is unprivileged user code against an isolated kernel.

1. **Profile the TLB geometry.** Determine set count and associativity of the
   L1 dTLB/iTLB and the shared L2 STLB, and the virtual-address bits that select
   each set. This fixes the mapping from kernel VA bits to TLB set index.

2. **Prime a target set.** Access a controlled eviction set of user pages that
   map to one chosen TLB set, filling its ways.

3. **Invoke the kernel** via a syscall so the kernel walks its (randomized)
   pages and installs translations — under PCID, these persist after return.

```c
// Probe one TLB set: prime it, enter the kernel, then re-time our own pages.
// A slow re-access (eviction) means the kernel installed a translation in
// THIS set -> the kernel touched a page whose VA bits index this set.
prime_tlb_set(set);
syscall(SYS_getpid);                 // kernel populates its tagged TLB entries
uint64_t t0 = rdtscp();
touch(eviction_page_for(set));       // our page in the same set
uint64_t t1 = rdtscp();
if (t1 - t0 > TLB_MISS_THRESHOLD)
    kernel_used_set[set] = 1;        // residual kernel entry collided here
```

4. **Scan all sets** and read off which sets the kernel populated. The occupied
   set indices reveal the kernel VA bits that select them, narrowing KASLR
   entropy. TagBleed combines this TLB channel with a complementary cache-based
   side channel to recover the remaining bits and fully derandomize the kernel
   image — including a fully remote KASLR break of a VM in under ~4 minutes.

??? example "Expected behavior"
    ```
    Defense bypassed: KPTI/KAISER kernel page-table isolation
    Root cause:       PCID/ASID-tagged TLB not flushed -> residual kernel entries
    Channel:          set-associative TLB; set index = f(virtual-address bits)
    Probe:            evict a TLB set, syscall, time re-access -> miss = kernel hit
    Leak:             kernel VA bits indexing populated sets => KASLR entropy
    Platform:         Intel Core i7-6700K (Skylake); combined with cache channel
    Result:           kernel derandomized; remote VM break < ~4 minutes
    ```

## Detection

The attack is a tight prime/syscall/time loop with high syscall and TLB-miss
rates; performance-counter anomaly detection on TLB misses per syscall can flag
it, imperfectly. The leak is otherwise architecturally silent.

## Mitigation

Flush kernel TLB tags on the user/kernel boundary (forgoing the PCID
performance benefit), or partition/randomize TLB-set usage so kernel set
occupancy carries no VA information; increase KASLR entropy beyond what the TLB
geometry can resolve. See
[../mitigation/kpti.md](../mitigation/kpti.md),
[../mitigation/kva-shadow.md](../mitigation/kva-shadow.md), and
[../mitigation/kernel-address-space-layout-randomization.md](../mitigation/kernel-address-space-layout-randomization.md);
compare the same-channel [TLBleed](tlbleed.md).

## References

- [Koschel et al., "TagBleed: Breaking KASLR on the Isolated Kernel Address Space using Tagged TLBs" (IEEE EuroS&P 2020) — paper PDF](https://comsec.ethz.ch/wp-content/files/tagbleed_eurosp20.pdf)
- [TagBleed paper (VU Amsterdam repository PDF)](https://research.vu.nl/ws/portalfiles/portal/253740912/TagBleed.pdf)
