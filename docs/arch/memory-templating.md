# Memory templating

> Profiling a DRAM module ahead of time to build a map of which exact bit offsets flip under Rowhammer, and in which direction, so later exploitation is deterministic.

## Mechanism

!!! note
    Rowhammer bit flips are not random noise: a cell that flips once tends to flip
    *again* under the same hammering pattern. Templating exploits this
    repeatability. The attacker sweeps memory, hammers candidate aggressor rows,
    and records every location where a flip occurs along with its **direction**
    (1->0 or 0->1) and offset within the page. The resulting "template" is a
    catalog of reliable, reproducible flips. Exploitation then becomes a placement
    problem: groom the victim's sensitive data so a security-critical bit lands on
    a templated cell whose flip direction is useful.

A subtlety the templating phase must account for is memory scrambling: the memory
controller encodes data before writing it to DRAM, so the logical flip direction
an attacker observes depends on the stored value. In practice a cell that resists
flipping in one direction for a given value almost always flips in the opposite
direction for the complementary value, so templating records both the offset and
the data pattern that produces the flip. Templating is a shared building block of
Drammer, Flip Feng Shui, RAMBleed, and most deterministic Rowhammer exploits.

## Walkthrough

The templating loop, conceptually:

```text
for each candidate victim row R:
    fill R and its neighbors with a known pattern (e.g. 0x00 / 0xFF / striped)
    hammer the aggressor rows around R many times
    read R back and diff against the pattern
    for each differing bit:
        record (physical_offset, bit_index, direction, data_pattern)
```

A minimal flip-finding inner loop (the hammer primitive itself) looks like:

```c
// a, b are addresses in two different rows of the same bank
while (hammer_count--) {
    *(volatile char *)a;   // activate row A
    *(volatile char *)b;   // activate row B
    asm volatile("clflush (%0)" :: "r"(a) : "memory");
    asm volatile("clflush (%0)" :: "r"(b) : "memory");
    asm volatile("mfence");
}
// then read the victim row and compare to the known pattern
```

Expected output of a templating pass is a flip table, e.g.:

```text
offset 0x0A3F  bit 3  dir 1->0  pattern 0xFF   (reproducible)
offset 0x1C08  bit 0  dir 0->1  pattern 0x00   (reproducible)
...
```

This table is the input to later placement-based attacks (page-table spraying,
Flip Feng Shui, Mayhem).

## Detection

Templating generates sustained, high-rate access patterns with frequent cache
flushes — the same footprint as Rowhammer itself, observable via performance
counters (LLC misses, DRAM activations) or by Rowhammer detectors that watch
activation rates per row.

## Mitigation

- ECC, TRR/PRAC, and increased refresh reduce or eliminate reproducible flips,
  shrinking the usable template.
- Domain-aware / guard-row allocation prevents the attacker from later steering
  victim data onto a templated cell.

## References

- [Drammer: Deterministic Rowhammer Attacks on Mobile Platforms (PDF)](https://vvdveen.com/publications/drammer.pdf)
- [Flip Feng Shui: Hammering a Needle in the Software Stack (USENIX 2016)](https://www.usenix.org/conference/usenixsecurity16/technical-sessions/presentation/razavi)
- [RAMBleed: Reading Bits in Memory Without Accessing Them (PDF)](https://rambleed.com/docs/20190603-rambleed-web.pdf)
