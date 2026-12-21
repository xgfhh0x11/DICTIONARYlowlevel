# Micro-op Cache Attack (I See Dead uops)

> Leaking secrets through the x86 micro-op (decoded-instruction) cache, a structure that sits *before* the L1 instruction cache and survives many existing Spectre fences.

## Mechanism

!!! note
    Modern x86 cores decode complex instructions into micro-ops once and cache the
    result in a small, set-associative **micro-op cache** (Intel DSB / AMD op
    cache) to skip re-decoding hot code. Whether a code region hits or misses in
    this cache is a function of recent execution history, and that timing is
    measurable. Because the micro-op cache is consulted *before* the L1i cache, it
    forms a covert/side channel that classic instruction-cache or branch
    mitigations do not cover.

"I See Dead µOps" (Ren, Moody, Taram, Jordan, Tullsen, Venkat; ISCA 2021) shows
two consequences. First, a same-thread / cross-thread covert channel built purely
from micro-op-cache contention. Second, and more important for transient
execution: the x86 `LFENCE` serializing fence stops *execution* from proceeding
but does **not** flush or prevent micro-ops from being filled into the micro-op
cache during transient (mispredicted) execution. So a Spectre gadget can imprint
secret-dependent state into the micro-op cache that persists after the fence and
after the squash, defeating LFENCE-based Spectre v1 mitigations.

## Walkthrough

The micro-op-cache covert channel mirrors a cache Prime+Probe, but the contended
resource is micro-op-cache sets rather than data-cache sets:

```text
Prime : execute enough distinct code "ways" to fill a target micro-op-cache set
Victim: runs; if its code maps to that set it evicts the attacker's micro-ops
Probe : re-execute the primed code blocks; time them
            fast  -> still cached -> victim did NOT touch the set (bit 0)
            slow  -> re-decoded   -> victim touched the set       (bit 1)
```

The transient variant exploits that LFENCE does not gate micro-op-cache fills:

```c
// Spectre-v1-style gadget, "protected" by LFENCE
if (x < array1_size) {        // mispredicted true; x is out of bounds
    _mm_lfence();             // stops data load speculation...
    secret = array1[x];       // ...but transient decode still fills uop cache
    transmit_via_uop_cache(secret);  // imprint persists past the squash
}
```

Because the channel lives in the front end, the imprint is recovered later by
timing decode of attacker code, not by timing data loads — which is why
LFENCE/data-cache flushing does not close it.

## Detection

Micro-op-cache pressure shows up in front-end performance counters (DSB hit/miss,
`idq.dsb_*` events on Intel). Abnormally high re-decode rates from an unprivileged
process are a weak indicator; there is no precise architectural signature.

## Mitigation

- Flushing or partitioning the micro-op cache on privilege/context boundaries
  (proposed in the paper) closes the channel but costs front-end throughput.
- Disabling SMT removes the cross-thread variant.
- Note: AMD's response states existing mitigations were not shown to be bypassed
  on their parts and recommends no new mitigation; the threat model is most acute
  against LFENCE-only Spectre defenses.

## References

- [I See Dead µOps: Leaking Secrets via Intel/AMD Micro-Op Caches (ISCA 2021)](https://dl.acm.org/doi/10.1109/ISCA52012.2021.00036)
- [Red Hat: Micro-operation (uop) cache attacks](https://access.redhat.com/articles/6041781)
- [AMD response to "I see dead µops" (AMD-SB-1006)](https://www.amd.com/en/resources/product-security/bulletin/amd-sb-1006.html)
