# TLB Contention Channel

> Co-located on a sibling hyperthread, time contention in the shared L1 dTLB / L2 sTLB to recover a victim's address-translation pattern even when caches are isolated.

## Mechanism

!!! note
    The MMU caches virtual-to-physical translations in a two-level TLB hierarchy: a
    split L1 (iTLB + dTLB) and a larger shared **L2 sTLB**, each partitioned into sets
    and ways like a data cache. On Intel cores with hyperthreading the **L1 dTLB and
    L2 sTLB are competitively shared between sibling hyperthreads** (the L1 iTLB is
    statically partitioned). An attacker on the sibling logical core fills a TLB
    eviction set, then times re-access: **higher latency on a monitored set means the
    victim performed a translation that contended the attacker's entries**, leaking
    the victim's page-level access pattern even when the LLC is isolated by CAT or TSX.
    Because the channel is only 4 KiB-granular and spatially coarse, TLBleed exploits
    the *temporal* access pattern plus machine learning to recover secrets.

The canonical instance is **TLBleed** (Gras, Razavi, Bos, Giuffrida, USENIX Security 2018).

## Walkthrough

1. **Reverse-engineer the TLB** (one-time per microarch) using Intel PMCs via `perf`
   (`dtlb_load_misses.stlb_hit`, `dtlb_load_misses.miss_causes_a_walk`) to find
   sets/ways and the set-selection hash (linear vs XOR-7/XOR-8).
2. **Build monitor/eviction sets:** virtual addresses that fill a single target set,
   all mapping to one physical page to remove data-cache noise.
3. **Co-locate via SMT:** pin the spy on the sibling hyperthread (affinity syscalls, or
   cloud co-residency).
4. **Time accesses unprivileged:** pointer-chase the set, timing with `rdtsc`/`rdtscp`
   bracketed by `lfence`; high latency means the victim translated an address in that set.
5. **Capture a temporal trace** of one signing operation (~2 ms) across the 16 L1 dTLB sets.
6. **Classify with an SVM:** identify the target set (defeating ASLR), classify
   dup-vs-add (EdDSA) operations, peak-detect into a bitstream, brute-force the residual.

??? example "Reverse-engineered structure & results (from the paper)"
    - **L1 dTLB:** 16 sets, 4 ways, linear hash, shared (Sandybridge..Coffeelake).
    - **L2 sTLB:** Skylake/Coffeelake 128 sets x 12 ways, XOR-7 hash; Broadwell-Xeon
      256 sets x 6 ways, XOR-8; sTLB sets shared with a 64-entry offset (top set bit
      XORed with hyperthread ID).
    - **EdDSA:** 256-bit Curve25519 key from a single capture, 17 s analysis, **98%**
      success (libgcrypt 1.6.3, non-constant-time). Per-uarch: Skylake 0.998,
      Broadwell 0.982, Coffeelake 0.998.
    - **RSA:** recovers **>92%** of a 1024-bit key from a single capture.
    - Still works under Intel **CAT** and inside **TSX** transactions.

## Detection

The attack is unprivileged and uses only `rdtsc` timing, leaving minimal trace. Defenses
such as Cloak (TSX) can be extended to abort on unexpected TLB-miss patterns, which is
both a detector and a mitigation.

## Mitigation

The paper's simplest fix is to **disable hyperthreading (SMT)** or schedule sensitive
processes isolated on a core (OpenBSD later disabled HT by default). Other options:
software TLB partitioning of the virtual address space, hardware partitioning of TLB ways
(extending Intel CAT / CATalyst), and extending TSX to capacity-abort on unexpected TLB
misses. Separating address spaces does **not** help — the TLB is physically shared.

## References

- [Translation Leak-aside Buffer: Defeating Cache Side-channel Protections with TLB Attacks (USENIX Security 2018)](https://www.usenix.org/conference/usenixsecurity18/presentation/gras)
- [TLBleed author preprint PDF (VUSec)](https://www.vusec.net/wp-content/uploads/2018/07/tlbleed-author-preprint.pdf)
