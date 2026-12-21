# Streamline (flushless cache covert channel)

> A fast cache covert channel over a shared read-only array larger than the LLC, where the cache itself buffers in-flight bits — no `clflush`, and sender and receiver run asynchronously.

## Mechanism

!!! note
    Streamline transmits over a **shared, read-only array larger than the LLC**
    (shared via shared libraries or OS page de-duplication / KSM). The sender
    encodes each bit by loading (or skipping) the *next sequential* array entry and
    immediately advancing — it **never waits for the receiver (asynchronous)** and
    **never uses `clflush` (flushless)**. The invariant that makes flushing
    unnecessary: because the array exceeds the cache size, by the time the sender's
    sequential walk **wraps around** to the start, the entries from the previous
    pass have already been **self-evicted** by the thrashing access pattern. The
    receiver lags behind, reading the same sequence and decoding each position as
    hit (fast, value-was-loaded) versus miss (slow). The cache acts as a buffer
    holding in-flight bits between the two parties.

## Walkthrough

Both parties walk the same oversized shared array sequentially; the sender's load
pattern encodes the bit at each index, the receiver times each index:

```c
// shared read-only array A, |A| > LLC size
// sender:
for (i = 0; ; i = (i+1) % N)
    if (bit(i)) (void)A[i];          // load => "1"; skip => "0"; never flush
// receiver (lags behind):
for (i = 0; ; i = (i+1) % N) {
    t0 = rdtsc(); (void)A[i]; t1 = rdtsc();
    decode(i, (t1 - t0) < HIT_THRESHOLD);   // hit => 1, miss => 0
}
```

Synchronization is bit-level asynchronous; only a coarse re-sync is needed
occasionally, plus a pseudorandom channel encoding to tolerate rate mismatch.

??? example "Reported performance (Intel Skylake, cross-core)"
    - 1788 KB/s at 0.3% bit-error rate.
    - ~3.6x Flush+Flush (496 KB/s) and ~3x Take-a-Way (588 KB/s); Flush+Reload
      baseline 298 KB/s.
    - Coarse re-synchronization roughly once every 200,000 bits, enabling
      transmission of billions of bits.

## Mitigation

Disabling memory de-duplication / KSM removes the shared backing array the
channel relies on. Cache partitioning between domains and randomized indexing
reduce the reliability of the self-eviction the channel depends on.

## References

- [Streamline: A Fast, Flushless Cache Covert-Channel Attack by Enabling Asynchronous Collusion (ASPLOS 2021, extended abstract)](https://asplos-conference.org/asplos2021/abstracts/asplos21-paper744-extended_abstract.pdf)
- [Streamline (ACM Digital Library)](https://dl.acm.org/doi/abs/10.1145/3445814.3446742)
- [Streamline artifact (GitHub)](https://github.com/gururaj-s/streamline)
