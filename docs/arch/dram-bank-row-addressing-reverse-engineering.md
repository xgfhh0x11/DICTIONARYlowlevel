# DRAM bank/row addressing reverse-engineering

> Recover the undocumented memory-controller functions that map a physical address to (channel, rank, bank, row) — using only row-buffer conflict timing — so attacks can place addresses in the *same bank* and *adjacent rows*.

## Mechanism

!!! note "Same-bank conflicts are a timing oracle"
    Each DRAM bank has one **row buffer**. Accessing two addresses that map to the
    **same bank but different rows** forces a row-buffer *conflict*: close the open
    row, activate the new one — measurably slower than two accesses to different
    banks (which proceed in parallel) or the same row (a buffer hit). DRAMA
    (Pessl et al.) turns this latency difference into an oracle: time many address
    pairs, and those that are consistently *slow* share a bank.

    The mapping itself is a set of **linear (XOR) functions** over physical
    address bits. The memory controller selects channel, rank, bank-group and bank
    by XOR-ing chosen address bits, e.g. conceptually:

    ```text
    bank_bit_0 = a[i] XOR a[j]
    bank_bit_1 = a[k] XOR a[l]
    channel    = a[m] XOR a[n] XOR ...
    ```

    Once you can cluster addresses by bank from timing, you solve for which bits
    XOR together to produce each selector — recovering the functions without any
    vendor documentation.

This mapping is the prerequisite for placing aggressors on neighbouring rows in
[double-sided rowhammer](double-sided-rowhammer.md), for cross-CPU covert
channels with no shared memory, and for any attack that must reason about
physical bank/row geometry. See [row-buffer conflict timing](row-buffer-conflict-timing.md)
for the underlying primitive.

## Walkthrough

**1. Get addresses with known low physical bits.** Allocate a large region;
2 MB transparent/explicit **hugepages** fix the low ~21 bits of the physical
address, and `/proc/self/pagemap` (where readable) gives the rest.

**2. Build the conflict timing test.** Repeatedly access a pair `(a, b)` with the
open row closed between accesses; take the median latency:

```c
// alternate a/b, flushing so each access re-activates a row
static uint64_t bank_time(volatile char *a, volatile char *b) {
    uint64_t best = ~0ull;
    for (int i = 0; i < REPS; i++) {
        uint64_t t0 = rdtscp();
        *a; *b;
        uint64_t t  = rdtscp() - t0;
        clflush(a); clflush(b);
        if (t < best) best = t;       // min filters noise
    }
    return best;                      // high => same-bank conflict
}
```

**3. Cluster into banks.** Pick a base address; scan candidates; any candidate
whose pairing with the base is *slow* (above the conflict threshold) is in the
same bank. Repeat to enumerate all banks.

??? example "Histogram of pair latencies (conceptual)"
    ```text
    $ ./drama --measure
    latency histogram (cycles):
       ~230  ████████████████  different bank (parallel)
       ~330  ████              same bank, row conflict   <-- threshold here
    recovered 16 same-bank clusters (banks x ranks)
    ```

    A clear bimodal split separates different-bank (fast) from same-bank-conflict
    (slow). The threshold sits between the two modes.

**4. Solve for the XOR functions.** Take many addresses from one bank cluster and
find the minimal set of address-bit XORs that is constant across the cluster;
those bit groups are the bank/rank/channel selector functions. The remaining
high bits form the **row** index.

!!! warning "Hugepages and pagemap are load-bearing"
    Without large pages (or another way to know physical bits), you cannot relate
    timing clusters back to address bits and the functions are unrecoverable.
    Modern kernels zero `pagemap` for unprivileged users; reverse engineering then
    falls back to relative/physical-probing methods.

!!! warning "Prefetchers and scheduling add noise"
    Disable/avoid the prefetcher pattern, pin the thread, and use a min/median
    filter — a single non-temporal stray access can misclassify a pair.

## Mitigation

This is a *capability* attacks depend on, not an attack with a direct fix:
randomized address mapping or scrambling raises the cost of recovery, but the
real defenses target the downstream attacks (TRR/ECC for Rowhammer, partitioning
for cross-CPU channels).

## References

- Peter Pessl, Daniel Gruss, Clémentine Maurice, Michael Schwarz, Stefan Mangard. *DRAMA: Exploiting DRAM Addressing for Cross-CPU Attacks.* USENIX Security 2016 — <https://www.usenix.org/conference/usenixsecurity16/technical-sessions/presentation/pessl>
- DRAMA preprint — <https://arxiv.org/abs/1511.08756>
- *Knock-Knock: Black-Box, Platform-Agnostic DRAM Address-Mapping Reverse Engineering* — <https://arxiv.org/pdf/2509.19568>
