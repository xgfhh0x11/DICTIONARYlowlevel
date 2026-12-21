# Pattern History Table Collision

> Spectre Variant 1 (Bounds Check Bypass, CVE-2017-5753): mistraining the conditional-branch Pattern History Table so a victim speculatively executes past a bounds check, then leaking the out-of-bounds data through a cache covert channel.

## Mechanism

Conditional branch outcomes are predicted by the **Pattern History Table (PHT)** — saturating counters indexed by a hash of recent branch history. When the predictor is confident a branch is *taken*, the CPU speculatively executes the taken path before the condition is actually resolved. If the prediction was wrong, the architectural results are discarded — but the microarchitectural side effects (cache state) are **not** rolled back.

!!! note "Why it works"
    A bounds check (`if (x < array1_size)`) is just a conditional branch. The PHT does not distinguish *which* `x` trained it — only the branch's recent taken/not-taken pattern. An attacker who repeatedly calls the victim gadget with **in-bounds** `x` trains the PHT to predict "taken." Then they supply an **out-of-bounds** `x`. The CPU mispredicts "in bounds," and *speculatively* dereferences `array1[x]` for an `x` that points at a secret, then uses that secret byte to index a second array — leaving a secret-dependent footprint in the cache that survives the misprediction rollback. The architectural bounds check is correct; the leak happens entirely in the speculative window.

## Walkthrough

The canonical Spectre v1 gadget from Kocher et al.:

```c
if (x < array1_size)
    y = array2[array1[x] * 512];
```

Attack steps:

```text
1. Train:   call the gadget many times with valid x (x < array1_size)
            -> PHT learns to predict the branch TAKEN.

2. Flush:   clflush every cache line of array2[ i * 512 ]  (i = 0..255)
            -> probe array starts uncached.

3. Trigger: call the gadget with a malicious out-of-bounds x such that
            &array1[x] points at the target secret byte k.
            The CPU mispredicts "in bounds" and speculatively computes
                array2[k * 512]
            pulling exactly ONE secret-dependent line of array2 into cache.

4. Reload:  time access to array2[ i * 512 ] for every i.
            The i with the fast (cached) access == the secret byte value k.
```

The `* 512` stride spaces each candidate byte value onto its own cache line (and across page granularity, ~4096-byte spacing) so the hardware prefetcher does not blur adjacent candidates and Flush+Reload can resolve a single distinct cache line.

```c
// Step 4: Flush+Reload recovery of the leaked byte
for (i = 0; i < 256; i++) {
    addr = &array2[i * 512];
    t0 = rdtscp();
    junk = *addr;                 // time the reload
    delta = rdtscp() - t0;
    if (delta < CACHE_HIT_THRESHOLD)
        results[i]++;             // i is a likely secret-byte value
}
```

!!! warning
    The bounds check is functionally correct — code review and most static analysis will not flag the gadget, because the leak only exists transiently during misprediction. Spectre v1 affects Intel, AMD, and ARM processors that perform conditional-branch speculation.

## Detection

There is no clean architectural signature; the speculative accesses are squashed. Practically, detection relies on (a) finding Spectre-v1 *gadgets* in source/binary (Microsoft's `/Qspectre`, oo7, Spectector) and (b) hardware performance counters showing anomalous mispredict + cache-miss patterns.

## Mitigation

- **`lfence` (speculation barrier)** between the bounds check and the dependent load — stops speculative execution of the gadget. Used by `__builtin_load_no_speculate` / Linux `barrier_nospec()`.
- **Index masking** — clamp `x` to the array bounds (`x & (array1_size - 1)` for power-of-two sizes, or `array_index_nospec()`), so even a misspeculated load stays in bounds.
- **Compiler mitigations** — MSVC `/Qspectre`, GCC/Clang Speculative Load Hardening.

Microcode alone does not fix v1; it is mitigated in software per-gadget, unlike Spectre v2 (branch target injection).

## References

- [Spectre Attacks: Exploiting Speculative Execution (Kocher et al., IEEE S&P 2019)](https://cseweb.ucsd.edu/~dstefan/cse227-spring21/papers/spectre.pdf)
- [Meltdown and Spectre official site](https://meltdownattack.com/)
- [Spectre (security vulnerability) — overview, CVE-2017-5753](https://en.wikipedia.org/wiki/Spectre_(security_vulnerability))
