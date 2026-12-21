# Cache Eviction Set Construction

> Build a minimal group of addresses that all map to one cache set, so you can evict a target line *without* `clflush` — the enabler for Prime+Probe and many transient-execution attacks.

## Mechanism

!!! note "Why it works"
    A set-associative cache with `S` sets and `W` ways places a physical address
    into a fixed set chosen by its **set-index bits**. Any `W` addresses that
    share those index bits (are *congruent*) and are mutually distinct in tag
    will, when all accessed, fully occupy that set and **evict** anything else
    that mapped there. Such a congruent group is an **eviction set**.

    With an eviction set you can flush a victim line using only ordinary loads —
    no `clflush`, no shared memory — which is exactly what attacks need when the
    target is unshared (cross-VM, JavaScript, kernel) or `clflush` is unavailable.

    See [Flush+Reload](../sidechannel/flush-reload.md) for the shared-memory cousin.

The hard part is finding congruent addresses when you only control **virtual**
addresses: the set index on the LLC depends on **physical** bits, and on Intel
the LLC is sliced by an undocumented hash. Naively you'd need to test huge
candidate pools. Vila, Köpf & Morales reduced the search from quadratic to
**linear** time with a group-reduction algorithm.

## Walkthrough

Start from a large pool of candidate addresses (e.g. from a 2 MB hugepage so low
bits of the physical address are known), then reduce it to exactly `W` congruent
lines for one target.

**1. Establish a timing test for "is `x` evicted by set `C`?"**

```c
// Access every address in candidate set C, then time the target x.
static int evicts(addr_t *C, size_t n, addr_t x) {
    volatile char s = *(volatile char*)x;   // bring x into cache
    for (size_t i = 0; i < n; i++) (void)*(volatile char*)C[i];
    uint64_t t = time_load(x);              // rdtscp around the load
    return t > MISS_THRESHOLD;              // slow => x was evicted
}
```

**2. Group reduction (linear-time, Vila et al.)** — repeatedly split the
candidate set into `W+1` groups; the group whose removal *still* leaves the set
able to evict the target is redundant, so drop it.

```text
function reduce(C, x):                  # C evicts x, |C| large
  while |C| > W:
    partition C into W+1 equal groups G_0..G_W
    for i in 0..W:
        if evicts(C \ G_i, x):          # x still evicted without G_i
            C = C \ G_i                 # G_i was redundant; discard it
            break
  return C                              # |C| == W : a minimal eviction set
```

**3. Verify the minimal set.**

```text
$ ./evset --target 0x7f...  --ways 16
candidate pool: 4096 lines
reduced to:     16 lines  (W=16)  in 41 ms
self-test: target reload after priming = 263 cycles (MISS)  -> OK
control:   target reload, no priming    =  74 cycles (HIT)
```

A fast control reload (no priming) vs. slow reload (after priming with the set)
confirms the 16 lines genuinely evict the target. That set now serves as the
"prime" step of [Prime+Probe](../sidechannel/flush-reload.md) on unshared memory.

!!! warning "Slice hashing & noise"
    On sliced Intel LLCs the same index bits can land in different slices; the
    reduction implicitly handles this by testing eviction empirically rather than
    computing the slice. Disable prefetchers (or stride access) and pin the thread
    to reduce noise, or the reduction may drop a non-redundant group.

## Detection

Construction itself is just memory accesses, but the *use* of eviction sets
(Prime+Probe) produces conflict-miss patterns observable via `perf` LLC-miss
counters, similar to [Flush+Reload](../sidechannel/flush-reload.md).

## Mitigation

- Randomized/encrypted cache indexing (e.g. CEASER/CEASER-S, Intel's later
  randomized LLC) periodically remaps lines so a found eviction set decays.
- Cache partitioning (Intel CAT) isolates security domains into separate ways.

## References

- Pepe Vila, Boris Köpf, José F. Morales. *Theory and Practice of Finding
  Eviction Sets.* IEEE S&P 2019 — <https://arxiv.org/abs/1810.01497>
