# Spectre

> Induce a victim to *transiently* execute instructions it would not architecturally run, encode the secret into microarchitectural state, and recover it through a covert channel.

## Mechanism

!!! note
    Modern CPUs speculate. To hide branch-resolution and memory latency they
    predict the outcome of branches (direction *and* target) and run ahead,
    executing instructions **transiently** — out of program order and before
    the controlling condition is known. If the prediction was wrong the CPU
    discards the architectural results (registers, flags, memory) and re-steers
    to the correct path. The invariant Spectre exploits: **the rollback is only
    architectural.** Transiently-executed instructions still leave *micro*architectural
    side effects — most famously a line pulled into the cache — that survive
    the squash.

    Kocher et al. define the attack as inducing "a victim to speculatively
    perform operations that would not occur during correct execution," leaking
    confidential information "via a side channel to the adversary." An attacker
    therefore (1) trains/poisons a predictor so the victim mis-speculates into
    a chosen path, (2) arranges that the transient path performs a
    *secret-dependent* memory access, and (3) recovers the secret from the
    microarchitectural footprint via a covert channel such as FLUSH+RELOAD.
    Unlike Meltdown, Spectre does not rely on a faulting instruction — it abuses
    *correct* speculation of the victim's own code.

## Walkthrough

The canonical disclosure gadget (Spectre Variant 1, PHT/bounds-check bypass)
from Kocher et al.:

```c
// array1_size, array1, array2 are in the victim. x is attacker-influenced.
if (x < array1_size) {
    y = array2[array1[x] * 4096];   // transiently runs for out-of-bounds x
}
```

1. **Train the predictor.** Call the gadget repeatedly with in-bounds `x` so
   the branch predictor learns the bounds check is "taken" (true).

2. **Mistrain + trigger.** Supply an out-of-bounds `x`. The CPU, still
   predicting "true", transiently executes the body: it reads the secret byte
   `array1[x]`, multiplies by the page size (`4096`) to spread it across
   distinct cache lines, and uses it to index `array2`. That load brings one
   secret-dependent line of `array2` into the cache.

3. **Recover via covert channel.** After the misspeculation is squashed, time
   accesses across `array2` (FLUSH+RELOAD). The one fast (cached) line reveals
   the secret byte.

```c
flush(array2);                 // evict all probe lines
victim_function(malicious_x);  // transient secret-dependent load happens here
for (i = 0; i < 256; i++)      // reload-and-time each candidate line
    if (reload_time(&array2[i * 4096]) < THRESHOLD)
        recovered = i;         // cached line == leaked byte value
```

??? example "Conceptual structure of the Spectre family"
    ```
    Spectre-PHT  (Variant 1)  Pattern History Table   -> mispredict branch DIRECTION
    Spectre-BTB  (Variant 2)  Branch Target Buffer    -> mispredict branch TARGET
    Spectre-RSB               Return Stack Buffer      -> mispredict RETURN target
    Spectre-STL  (Variant 4)  store-to-load forwarding -> speculative stale load
    ```
    The shared invariant across all variants: a microarchitectural predictor is
    steered, a transient secret-dependent access occurs, and a covert channel
    exfiltrates the result. Variants differ only in *which* predictor is abused.

## Detection

There is no clean architectural trace — by design the transient path is rolled
back. Hardware performance counters (branch mispredictions, cache misses) are
noisy proxies and easily evaded; practical defense is preventive, not detective.

## Mitigation

Mitigations are per-variant and combine software and hardware/microcode:
serializing barriers (`lfence`), Speculative Load Hardening / branchless bounds
masking for PHT, and indirect-branch controls (retpoline, IBRS/eIBRS, IBPB,
STIBP) for BTB. See the BTB notes for the indirect-branch-specific defenses.
Per Canella et al., no single deployed defense covers every variant.

See also: [Spectre-BTB](spectre-btb.md), [FLUSH+RELOAD](flush-reload.md),
[PRIME+PROBE](prime-probe.md).

## References

- [Kocher et al., "Spectre Attacks: Exploiting Speculative Execution" (IEEE S&P 2019 / arXiv:1801.01203)](https://arxiv.org/abs/1801.01203)
- [Canella, Van Bulck, Schwarz et al., "A Systematic Evaluation of Transient Execution Attacks and Defenses" (USENIX Security 2019 / arXiv:1811.05441)](https://arxiv.org/abs/1811.05441)
