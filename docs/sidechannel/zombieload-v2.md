# ZombieLoad v2

> A TSX Asynchronous Abort (TAA) variant of ZombieLoad that samples stale in-flight buffer data on Intel CPUs which already carry hardware MDS mitigation, including Cascade Lake (CVE-2019-11135).

## Mechanism

!!! note
    ZombieLoad v2 is the **TSX Asynchronous Abort (TAA)** variant of MDS. Intel
    TSX lets a thread run a hardware transaction (`xbegin` … `xend`); if the
    transaction conflicts with another agent — a cache-line eviction, a snoop
    from the sibling thread, or an internal buffer condition — it is *aborted
    asynchronously*. During the window between the abort condition arising and
    the architectural rollback, loads inside the transaction can still
    transiently forward **stale data** from internal buffers (line fill buffer,
    load ports, store buffer), exactly as in the original
    [ZombieLoad](zombieload.md) fill-buffer leak.

The crucial difference is the trigger. The first MDS wave relied on a
faulting/assisting load. Newer parts (e.g. Cascade Lake) shipped with the
silicon MDS fix and were marketed as MDS-immune — but that fix did **not** cover
the TSX abort path. TAA reuses the same buffer-sampling primitive through a TSX
transaction instead of a page fault, so a CPU that is "MDS-mitigated" can still
leak. This is why ZombieLoad v2 received its own identifier, **CVE-2019-11135**,
separate from the original MFBDS [CVE-2018-12130].

As with all MDS, the attacker samples *whatever is in flight* rather than a
chosen address, then encodes the transient byte into cache state and recovers it
with [Flush+Reload](flush-reload.md).

## Walkthrough

!!! warning
    For authorized research only. This documents the public, patched TAA
    primitive for defensive understanding — illustrative, not a complete
    weaponized exploit.

The TSX transaction both creates the speculation window and silently swallows
the abort, removing the need for a fault handler. A 256-line Flush+Reload oracle
is the receiver:

```c
uint8_t oracle[256 * 4096];

void leak_taa(void *ptr) {
    if (_xbegin() == _XBEGIN_STARTED) {   // start TSX transaction
        uint8_t v = *(volatile uint8_t *)ptr;  // transiently forwards STALE buffer byte
        // encode into the cache before the transaction aborts/commits
        (void)oracle[v * 4096];
        _xend();
    }
    // an async abort here rolls back architecturally, but the cache
    // footprint of oracle[v*4096] survives.
}
```

The receiver then times the oracle to recover the leaked byte:

```c
for (int v = 0; v < 256; v++) {
    unsigned t = time_load(&oracle[v * 4096]); // rdtscp around the access
    if (t < CACHE_HIT_THRESHOLD) recovered = v;
    _mm_clflush(&oracle[v * 4096]);            // reset for next round
}
```

??? example "Expected behavior"
    On a TSX-capable, MDS-hardened Intel core (e.g. Cascade Lake) without the
    TAA microcode/OS fix, the loop yields a stream of bytes the attacker never
    wrote — data in flight on the core or its SMT sibling. The disclosure showed
    TAA recovering the root password hash from `/etc/shadow` in roughly four
    seconds, far faster than the original RIDL timing. With TSX disabled, or with
    the TAA microcode plus `VERW`/`MD_CLEAR` buffer clearing on transitions, the
    oracle returns only noise.

## Detection

Like all MDS, the abort path leaves no architectural fault or log entry. Useful
signals are environmental: processes issuing frequent `xbegin`/`xend`
transactions that abort at a high rate combined with Flush+Reload timing loops,
and platform attestation of whether TSX is disabled or the TAA mitigation is
active (Linux exposes state via `/sys/devices/system/cpu/vulnerabilities/tsx_async_abort`).

## Mitigation

- **Disable TSX** (`tsx=off`, or microcode that allows clearing `RTM`/`HLE`):
  removing transactional memory eliminates the abort path TAA depends on. This
  is the primary, most complete fix. See
  [TSX Asynchronous Abort mitigation](../mitigation/tsx-asynchronous-abort-mitigation.md).
- **`VERW` / `MD_CLEAR`** buffer overwrite on context switch and VM entry, as for
  the rest of MDS — see [MDS buffer clear (VERW)](../mitigation/mds-buffer-clear.md).
- **Disable SMT/hyperthreading** to close concurrent cross-sibling sampling.

## References

- [ZombieLoad / TAA — zombieloadattack.com](https://zombieloadattack.com/)
- [TAA in the MDS family — mdsattacks.com](https://mdsattacks.com/)
- [Microarchitectural Data Sampling (TAA / ZombieLoad v2) — Wikipedia](https://en.wikipedia.org/wiki/Microarchitectural_Data_Sampling)
