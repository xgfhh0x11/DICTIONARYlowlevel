# MemJam

> An intra-cache-line side channel that abuses 4K-aliasing false read-after-write dependencies (store-to-load forwarding stalls) to leak sub-cache-line, byte-granular access patterns and break constant-time crypto in SGX.

## Mechanism

MemJam (Moghimi, Eisenbarth, Sunar; CT-RSA 2018, arXiv:1711.08002) breaks the
assumption that hiding which *cache line* is accessed is enough. Classic
"constant-time" crypto defenses ensure secret-dependent accesses all fall in the
same set of cache lines, so cache attacks (which have only cache-line, 64-byte,
granularity) cannot distinguish them. MemJam reaches *inside* the cache line by
exploiting a microarchitectural quirk of Intel's memory-disambiguation unit:
**4K aliasing**.

!!! note "The invariant: the CPU disambiguates loads vs. stores using only the low 12 address bits"
    The processor tries to forward a recent store to a dependent load. To decide
    quickly whether a load depends on an in-flight store, it compares only the
    **low 12 bits** of their addresses (the page offset), because the upper bits
    require physical-address translation that is not yet available. Two addresses
    that are a multiple of **4 KB** apart share those low 12 bits, so the CPU
    sees a *false* read-after-write dependency even though the accesses are to
    different physical lines. When this happens, store-to-load forwarding stalls
    and the load is reissued with a penalty of about **5 cycles**. The penalty
    fires based on the **last 12 bits** of the victim's address — and those bits
    include the *intra-cache-line* offset. By placing an attacker store at a
    chosen 4 KB-aliasing offset and timing the resulting stalls, the attacker
    learns which byte/word *within* a cache line the victim touched — finer than
    any cache-line attack.

## Walkthrough

The attacker (a co-located hyperthread sibling, or a malicious OS hosting an SGX
enclave) repeatedly writes to an address that 4K-aliases the victim's
secret-dependent reads, then measures how much the contention slows the victim.

1. **Pick the aliasing offset.** Choose an attacker address whose low 12 bits
   equal the offset of the victim sub-cache-line location of interest. Any address
   `4096*k` away aliases.

2. **Generate the false dependency.** Continuously issue stores at that offset
   from the sibling logical core. When the victim issues a load whose low 12 bits
   match, the disambiguation logic raises a false RAW hazard and reissues the load.

3. **Measure.** Either time the victim's overall execution (a slowdown of the
   secret-dependent operation reveals it touched the aliasing offset) or use a
   `movb store / movb load` probe loop timed with `RDTSC`, observing the ~5-cycle
   forwarding stall.

??? example "Why this beats cache-line constant time (AES T-tables / SM4)"
    The authors attacked:

    - A **constant-time / cache-protected AES** implementation in **Intel IPP**
      (which uses a single small S-box / preloads tables so cache attacks see only
      4 cache lines), and a **SM4** implementation with cache protection in IPP.
    - **AES inside an SGX enclave**.

    Because these defenses only equalize accesses at cache-line granularity, the
    secret index *within* the line still varies — exactly the signal MemJam reads.
    The intra-cache-line leakage let MemJam recover keys that cache attacks could
    not. Unlike CacheBleed (limited to older microarchitectures and cache-bank
    conflicts), MemJam applies to all major Intel processors including the SGX-
    capable generations.

## Mitigation

The root cause is software that lets a secret influence the *offset within a
cache line* of an access. Mitigations:

- **True constant-time at byte granularity** — secret-independent access offsets,
  not just secret-independent cache lines; e.g., always touch every byte/word of
  the table, or use bit-sliced implementations with no data-dependent addressing.
- Avoid secret-dependent table lookups entirely (vectorized/bit-sliced AES).
- For SGX threat models, do not co-schedule untrusted sibling hyperthreads with
  enclave threads (disable HT on the enclave core), removing the contention path.

## References

- [MemJam: A False Dependency Attack against Constant-Time Crypto Implementations (arXiv:1711.08002)](https://arxiv.org/abs/1711.08002)
- [MemJam (CT-RSA 2018) — SpringerLink](https://link.springer.com/chapter/10.1007/978-3-319-76953-0_2)
