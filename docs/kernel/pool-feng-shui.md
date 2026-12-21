# Pool Feng Shui (kernel pool grooming)

> Deterministically shaping the Windows kernel pool by spraying many same-size allocations and selectively freeing them, so a vulnerable object lands adjacent to a chosen victim object — turning an unreliable overflow/UAF into a predictable corruption.

## Mechanism

!!! note
    The kernel pool is a size-segregated allocator: requests of a given rounded size are served from the same free/lookaside structures, so allocations of identical size tend to be placed **contiguously** when the pool is otherwise busy. The attacker exploits this determinism. By first **spraying** a large number of identically sized, attacker-controlled objects, the pool's free regions are consumed and fresh allocations become densely packed. Then **punching holes** — freeing every Nth sprayed object — creates predictable gaps exactly one object wide. A subsequent allocation of the vulnerable buffer drops into a known hole, guaranteeing a chosen victim object sits immediately *after* it.

    The technique does not exploit a bug by itself; it **removes randomness** so a separate primitive (linear pool overflow, off-by-one, or use-after-free reclamation) reliably hits a target whose corruption is useful — e.g. an object header whose `TypeIndex`/callback pointer or embedded length field can be steered. On modern builds the per-CPU **Low Fragmentation Heap (kLFH / segment pool)** changes the layout math, so grooming must account for LFH buckets and subsegment behaviour.

## Walkthrough

The classic HEVD pool-overflow exercise (rootkits.xyz / FuzzySecurity) sprays `CreateEventA` Event objects in the non-paged pool. Event objects are small, fixed-size, fully attacker-allocated, and freed on demand with `CloseHandle` — ideal grooming filler.

**Step 1 — Spray to fill and densify the pool.**

```python
# Allocate two large arrays of identically-sized Event objects (NonPagedPool)
spray_event1 = []
for i in range(10000):
    spray_event1.append(kernel32.CreateEventA(None, False, False, None))

spray_event2 = []
for i in range(5000):
    spray_event2.append(kernel32.CreateEventA(None, False, False, None))
```

**Step 2 — Punch holes (free a regular pattern) to create one-object gaps.**

```python
# Free a strided pattern from the second array to open predictable holes
for i in range(0, len(spray_event2), 16):
    for j in range(0, 8, 1):
        kernel32.CloseHandle(spray_event2[i + j])
```

**Step 3 — Allocate the vulnerable buffer into a hole.**

The vulnerable allocation (here a 0x1f8-byte buffer tagged `kcaH`) now lands flush against surviving Event objects. A linear overflow from it overwrites the adjacent object's `POOL_HEADER` and object body — the groom guarantees the neighbour is an Event, not random pool data.

??? example "Adjacency after grooming (conceptual !pool view)"
    ```
    ffffd00`2a1c0000  size:  0x200  Used  tag: kcaH  <-- vulnerable buffer (overflow source)
    ffffd00`2a1c0200  size:  0x040  Used  tag: Even  <-- victim Event (corruption target)
    ffffd00`2a1c0240  size:  0x040  Used  tag: Even
    ...
    ```

!!! warning
    Spray counts, hole stride, and chunk sizes are build- and load-dependent. Over-spraying can exhaust the pool and bugcheck; under-spraying leaves the layout noisy. Reliable grooms tune these empirically per target and account for kLFH bucketing on Windows 10/11.

## Detection

- A low-privilege process creating tens of thousands of kernel objects (Events, named pipes, reserve objects) in a tight burst, then mass-freeing in a strided pattern, is an anomalous grooming signature.
- Pool corruption that survives to a `CloseProcedure`/callback with a non-canonical or user-range pointer is a strong post-exploitation indicator.

## Mitigation

- **kLFH randomization** (Windows 10 19H1+) introduces per-bucket allocation randomness, degrading deterministic adjacency.
- Pool header integrity checks and **PoolQuota / safe-unlinking** detect corrupted `POOL_HEADER` fields on free.
- Type-isolation of sensitive objects and dedicated pools reduce the supply of useful adjacent victims.

See also: [hevd-pool-buffer-overflow-scenario](hevd-pool-buffer-overflow-scenario.md), [non-paged-pool-overflow-exploitation](non-paged-pool-overflow-exploitation.md), [low-fragmentation-heap-grooming](../primitive/low-fragmentation-heap-grooming.md), [named-pipe-non-paged-pool-grooming](named-pipe-non-paged-pool-grooming.md), [pool-lookaside-list-confusion](pool-lookaside-list-confusion.md).

## References

- [Tarjei Mandt — Kernel Pool Exploitation on Windows 7 (Black Hat DC 2011, whitepaper)](https://media.blackhat.com/bh-dc-11/Mandt/BlackHat_DC_2011_Mandt_kernelpool-wp.pdf)
- [rootkits.xyz — Windows Kernel Exploitation Tutorial Part 4: Pool Feng-Shui → Pool Overflow](https://rootkits.xyz/blog/2017/11/kernel-pool-overflow/)
- [j00ru — Exploiting a Windows 10 PagedPool off-by-one (WCTF 2018)](https://j00ru.vexillium.org/2018/07/exploiting-a-windows-10-pagedpool-off-by-one/)
